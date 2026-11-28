import {spawn} from 'node:child_process';
import {mkdir,readFile,writeFile} from 'node:fs/promises';
import {resolve,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {probeRenderer} from './renderer_probe.mjs';
import {acceptedCleanup,acceptedBaselineLaunch} from './launch_protocol.mjs';
import {helperControl,boundedCleanup} from './helper_control.mjs';

const directory=fileURLToPath(new URL('.',import.meta.url));
const output=resolve(process.env.HONGAI_RENDERER_EVIDENCE??'');
const baseline=process.env.HONGAI_RENDERER_STARTUP_MODE==='NORMAL_NO_ARGUMENT_BASELINE';
let helper,control,ready=false,probe,buffer='',bytes=0,evidenceAllowed=false;
const events=[];
const symbolic = value => /^[A-Z0-9_]{1,100}$/.test(value??'')?value:'CI_PROBE_FAILED';
async function main(){
  if(process.env.GITHUB_ACTIONS!=='true'||process.env.RUNNER_ENVIRONMENT!=='github-hosted'||!process.env.HONGAI_RENDERER_EVIDENCE)throw Error('DISPOSABLE_NATIVE_CI_ONLY');
  if(process.env.HONGAI_RENDERER_STARTUP_MODE&&!['NORMAL_NO_ARGUMENT_BASELINE','PUBLIC_CDP_PROBE'].includes(process.env.HONGAI_RENDERER_STARTUP_MODE))throw Error('EXPLICIT_CI_MODE_REQUIRED');
  if(baseline&&!['darwin','win32'].includes(process.platform))throw Error('NATIVE_NORMAL_STARTUP_BASELINE_ONLY');
  if(output!==resolve(directory,'dist'))throw Error('OWNED_CI_EVIDENCE_DIRECTORY_REQUIRED');
  evidenceAllowed=true;
  await mkdir(output,{recursive:true});
  const session=resolve(process.env.HONGAI_RENDERER_SESSION??'');
  if(!process.env.HONGAI_RENDERER_SESSION||!process.env.HONGAI_OFFICIAL_CI_APP)throw Error('EXPLICIT_CI_PATHS_REQUIRED');
  const args=process.platform==='darwin'?[join(directory,'mac_ci_probe.py'),...(baseline?['--startup-baseline']:[]),process.env.HONGAI_OFFICIAL_CI_APP,session]:['-NoProfile','-NonInteractive','-File',join(directory,'windows_ci_probe.ps1'),'-SessionDirectory',session,...(baseline?['-StartupBaseline']:[])];
  const program=process.platform==='darwin'?'python3':join(process.env.WINDIR,'System32','WindowsPowerShell','v1.0','powershell.exe');
  helper=spawn(program,args,{shell:false,windowsHide:true,stdio:['pipe','pipe','pipe']});
  const closed=new Promise(resolve=>helper.once('close',(code,signal)=>resolve({code,signal})));
  let readyResolve,readyReject; const isReady=new Promise((resolve,reject)=>{readyResolve=resolve;readyReject=reject;});
  control=helperControl(helper.stdin,()=>{if(!ready)readyReject(Error('NATIVE_CI_CONTROL_PIPE_CLOSED'));});
  helper.stdout.setEncoding('utf8');
  helper.stdout.on('data',data=>{
    bytes+=Buffer.byteLength(data);if(bytes>32768){events.push({type:'error',code:'LAUNCHER_OUTPUT_LIMIT'});readyReject(Error('LAUNCHER_OUTPUT_LIMIT'));control.stop();return;}
    buffer+=data;
    for(;;){const end=buffer.indexOf('\n');if(end<0)break;const line=buffer.slice(0,end);buffer=buffer.slice(end+1);let event;
      try{event=JSON.parse(line);}catch{events.push({type:'error',code:'LAUNCHER_OUTPUT_NOT_SYMBOLIC_JSON'});readyReject(Error('LAUNCHER_OUTPUT_NOT_SYMBOLIC_JSON'));control.stop();return;}
      events.push(event);
      if(event.type==='ready'){if(ready){readyReject(Error('LAUNCHER_DUPLICATE_READY'));return;}ready=true;readyResolve(event);}
      if(event.type==='error')readyReject(Error(symbolic(event.code)));
    }
  });
  // Native stderr may contain package paths or client diagnostics. Do not
  // persist or display it; the helper emits only bounded symbolic errors.
  helper.stderr.on('data',()=>{});
  helper.once('error',()=>readyReject(Error('NATIVE_CI_HELPER_UNAVAILABLE')));
  helper.once('close',()=>{if(!ready)readyReject(Error('NATIVE_CI_HELPER_ENDED_BEFORE_READY'));});
  const timer=setTimeout(()=>readyReject(Error('NATIVE_CI_READY_TIMEOUT')),60000);
  let failure=null,cleanup=null;
  try{
    const launch=await isReady;
    if(baseline){
      if(!acceptedBaselineLaunch(launch))throw Error('OFFICIAL_NORMAL_STARTUP_BASELINE_NOT_ACCEPTED');
      probe={schema:'hongai.official-startup-baseline.v1',source:'SIGNED_OFFICIAL_CLIENT_NORMAL_STARTUP_WITHOUT_DEBUG_ARGUMENTS',executionPlatform:process.platform,executionArchitecture:process.arch,generatedUtc:new Date().toISOString(),normalStartupObservedSeconds:30,normalStartupBaselineObserved:true,signatureVerified:true,rendererModelReadbackAccepted:false,nativeHardwareReadsCovered:false,accountBusinessTested:false,fullEnvironmentAccepted:false,customerProfileRead:false,cookiesOrTokensRead:false,hostNetworkModified:false,officialCodeModified:false};
    }else{
    const model=JSON.parse(await readFile(new URL('./fixtures/'+(process.platform==='win32'?'windows-x64.json':process.arch==='arm64'?'macos-arm64.json':'macos-x64.json'),import.meta.url),'utf8'));
    // Deliberately select a different supported renderer core count/zone to
    // establish actual mutation, rather than treating a coincidental match
    // with the host's default as proof of model adoption.
    model.hardware.cpu.physicalCores=2;model.hardware.cpu.logicalCores=2;model.revision+=1;model.regional.timeZone='America/New_York';model.regional.locale='en-US';
    probe=await probeRenderer(launch.port,model,launch);
    if(!probe.rendererModelReadbackAccepted)throw Error('ACTUAL_RENDERER_MODEL_READBACK_NOT_ACCEPTED');
    }
  }catch(error){failure=error;}finally{
    clearTimeout(timer);control.stop('stop\n');
    cleanup=await boundedCleanup(closed,30000);
  }
  const cleanupAccepted=Boolean(cleanup&&!control.failed&&acceptedCleanup(events,cleanup.code,cleanup.signal));
  if(probe){probe.launcherSessionAccepted=cleanupAccepted;probe.testAccepted=cleanupAccepted&&!failure;await writeFile(join(output,baseline?'official-startup-baseline.json':'official-renderer-model-probe.json'),JSON.stringify(probe,null,2)+'\n',{flag:'wx'});}
  const lastError=events.findLast(x=>x.type==='error');
  const observed=lastError?.processExit;
  const officialProcessExit=observed&&typeof observed.observed==='boolean'?{observed:observed.observed,exitCode:Number.isInteger(observed.exitCode)&&observed.exitCode>=-128&&observed.exitCode<=255?observed.exitCode:null,signalNumber:Number.isInteger(observed.signalNumber)&&observed.signalNumber>=0&&observed.signalNumber<=128?observed.signalNumber:null,signalName:typeof observed.signalName==='string'&&/^SIG[A-Z0-9]{1,20}$/.test(observed.signalName)?observed.signalName:null,terminationObserved:typeof observed.terminationObserved==='boolean'?observed.terminationObserved:null,exitStatusSource:observed.exitStatusSource==='NSWORKSPACE_PID_LIVENESS_NO_EXIT_STATUS'?observed.exitStatusSource:null}:null;
  const cleanupEvent=events.findLast(x=>typeof x.cleanupVerified==='boolean');
  const helperCleanupVerified=cleanupEvent?.cleanupVerified??null;
  const sd=lastError?.startupDiagnostics;
  const startupDiagnostics=sd?Object.fromEntries(['stdoutBytesObserved','stderrBytesObserved','capturedBytes','captureLimitBytes','captureTruncated','pipesReachedEOF','observedLimitReached','rawTextExported'].filter(k=>typeof sd[k]==='boolean'||Number.isInteger(sd[k])&&sd[k]>=0&&sd[k]<=2097152).map(k=>[k,sd[k]])):null;
  if(startupDiagnostics)startupDiagnostics.codes=Array.isArray(sd.codes)?sd.codes.filter(x=>typeof x==='string'&&/^[A-Z0-9_]{1,100}$/.test(x)).slice(0,12):[];
  const le=lastError?.launchServicesError;
  const launchServicesError=le&&typeof le.nativeErrorDomain==='string'&&/^[A-Z0-9_]{1,32}$/.test(le.nativeErrorDomain)&&Number.isInteger(le.nativeErrorCode)&&Math.abs(le.nativeErrorCode)<=2147483647?{domain:le.nativeErrorDomain,code:le.nativeErrorCode}:null;
  await writeFile(join(output,'launcher-outcome.json'),JSON.stringify({cleanupAccepted,helperCleanupVerified,helperControlPipeError:control.failed,cleanupAcceptedMeaning:'ENTIRE_READY_FINISHED_EXIT_PROTOCOL_NOT_CLEANUP_ONLY',exitCode:cleanup?.code??null,signal:cleanup?.signal??null,readyReceived:ready,lastErrorCode:lastError?symbolic(lastError.code):null,phase:lastError?.phase?symbolic(lastError.phase):lastError?.stage?symbolic(lastError.stage):null,startupMethod:lastError?.startupMethod?symbolic(lastError.startupMethod):null,officialProcessExit,startupDiagnostics,launchServicesError},null,2)+'\n');
  if(failure)throw failure;
  if(!cleanupAccepted)throw Error(lastError?symbolic(lastError.code):'OWNED_CI_CLEANUP_NOT_CONFIRMED');
  console.log(JSON.stringify({source:probe.source,normalStartupBaselineAccepted:baseline,rendererModelReadbackAccepted:!baseline,launcherSessionAccepted:true,fullEnvironmentAccepted:false}));
}

try{await main();}catch(error){
  control?.stop('stop\n');
  const report={schema:'hongai.official-renderer-probe-failure.v1',generatedUtc:new Date().toISOString(),status:'NOT_ACCEPTED',code:symbolic(error.message),readyReceived:ready,rendererReportSaved:Boolean(probe),fullEnvironmentAccepted:false};
  if(evidenceAllowed){await mkdir(output,{recursive:true});await writeFile(join(output,'renderer-probe-failure.json'),JSON.stringify(report,null,2)+'\n');}
  console.error(JSON.stringify(report));process.exitCode=2;
}
