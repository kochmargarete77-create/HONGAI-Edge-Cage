import http from 'node:http';
import {readFile, writeFile} from 'node:fs/promises';
import {pathToFileURL} from 'node:url';

const TIMEZONES = new Set(['America/Los_Angeles', 'America/New_York', 'America/Chicago', 'America/Denver', 'America/Phoenix', 'Pacific/Honolulu']);
const METHODS = new Set(['Target.getTargets', 'Target.attachToTarget', 'Target.detachFromTarget', 'Emulation.setTimezoneOverride', 'Emulation.setLocaleOverride', 'Emulation.setHardwareConcurrencyOverride', 'Runtime.evaluate']);
const READBACK = `(() => ({ logicalCores: navigator.hardwareConcurrency, intlTimeZone: Intl.DateTimeFormat().resolvedOptions().timeZone, intlLocale: Intl.DateTimeFormat().resolvedOptions().locale, navigatorLanguage: navigator.language, platform: navigator.platform }))()`;

export function rendererModel(input) {
  const timeZone = input?.regional?.timeZone;
  const locale = input?.regional?.locale;
  const logicalCores = input?.hardware?.cpu?.logicalCores;
  if (!TIMEZONES.has(timeZone) || !['en-US', 'en-GB'].includes(locale) || !Number.isInteger(logicalCores) || logicalCores < 1 || logicalCores > 128) throw Error('SUPPORTED_RENDERER_MODEL_REQUIRED');
  return Object.freeze({timeZone, locale, logicalCores});
}

export function debuggerAddress(value, expectedPort) {
  const u = new URL(value);
  if (u.protocol !== 'ws:' || u.hostname !== '127.0.0.1' || Number(u.port) !== expectedPort || u.username || u.password || u.search || u.hash || !/^\/devtools\/browser\/[A-Za-z0-9-]+$/.test(u.pathname)) throw Error('OWN_LOOPBACK_BROWSER_DEBUGGER_REQUIRED');
  return u.href;
}

function versionEndpoint(port) {
  return new Promise((resolve, reject) => {
    const request = http.get({host: '127.0.0.1', port, path: '/json/version', agent: false, timeout: 5000}, response => {
      if (response.statusCode !== 200) { response.resume(); reject(Error('DEBUGGER_HTTP_STATUS_REJECTED')); return; }
      const chunks = []; let size = 0;
      response.on('data', chunk => { size += chunk.length; if (size > 65536) request.destroy(Error('DEBUGGER_METADATA_LIMIT')); else chunks.push(chunk); });
      response.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks))); } catch { reject(Error('DEBUGGER_METADATA_INVALID')); } });
      response.on('error', () => reject(Error('DEBUGGER_METADATA_READ_FAILED')));
    });
    request.on('timeout', () => request.destroy(Error('DEBUGGER_METADATA_TIMEOUT')));
    request.on('error', () => reject(Error('DEBUGGER_METADATA_UNAVAILABLE')));
  });
}

class CDP {
  constructor(socket) {
    this.socket = socket; this.sequence = 0; this.pending = new Map(); this.closed = false;
    socket.addEventListener('message', event => {
      if (typeof event.data !== 'string' || Buffer.byteLength(event.data) > 131072) { this.close(); return; }
      let message; try { message = JSON.parse(event.data); } catch { this.close(); return; }
      if (!message.id) return;
      const waiting = this.pending.get(message.id); if (!waiting) return;
      this.pending.delete(message.id); clearTimeout(waiting.timer);
      if (message.error) waiting.reject(Error('CDP_METHOD_NOT_SUPPORTED_OR_REJECTED'));
      else waiting.resolve(message.result ?? {});
    });
    socket.addEventListener('close', () => this.close());
    socket.addEventListener('error', () => this.close());
  }
  static async open(url) {
    const socket = new WebSocket(url);
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => { socket.close(); reject(Error('DEBUGGER_WEBSOCKET_TIMEOUT')); }, 5000);
      socket.addEventListener('open', () => { clearTimeout(timer); resolve(); }, {once:true});
      socket.addEventListener('error', () => { clearTimeout(timer); reject(Error('DEBUGGER_WEBSOCKET_UNAVAILABLE')); }, {once:true});
    });
    return new CDP(socket);
  }
  command(method, params={}, sessionId) {
    if (!METHODS.has(method) || this.closed || this.pending.size >= 4) return Promise.reject(Error('DEBUGGER_COMMAND_NOT_ALLOWED'));
    const id = ++this.sequence;
    return new Promise((resolve,reject) => {
      const timer = setTimeout(() => { this.pending.delete(id); reject(Error('DEBUGGER_COMMAND_TIMEOUT')); }, 7000);
      this.pending.set(id,{resolve,reject,timer});
      try { this.socket.send(JSON.stringify({id,method,params,...(sessionId ? {sessionId} : {})})); }
      catch { clearTimeout(timer); this.pending.delete(id); reject(Error('DEBUGGER_SEND_FAILED')); }
    });
  }
  close() {
    if (this.closed) return; this.closed = true;
    for (const {reject,timer} of this.pending.values()) { clearTimeout(timer); reject(Error('DEBUGGER_CLOSED')); }
    this.pending.clear(); this.socket.close();
  }
}

export function projectReadback(result) {
  const value = result?.result?.value;
  if (result.exceptionDetails || !value || !Number.isInteger(value.logicalCores) || value.logicalCores < 1 || value.logicalCores > 4096) throw Error('ACTUAL_RENDERER_READBACK_INVALID');
  for (const key of ['intlTimeZone','intlLocale','navigatorLanguage','platform']) if (typeof value[key] !== 'string' || value[key].length > 100 || /[\x00-\x1f]/.test(value[key])) throw Error('ACTUAL_RENDERER_READBACK_INVALID');
  return {logicalCores:value.logicalCores,intlTimeZone:value.intlTimeZone,intlLocale:value.intlLocale,navigatorLanguage:value.navigatorLanguage,platform:value.platform};
}

export async function probeRenderer(port, input, evidence={}) {
  if (process.env.GITHUB_ACTIONS !== 'true' || process.env.RUNNER_ENVIRONMENT !== 'github-hosted') throw Error('DISPOSABLE_NATIVE_CI_ONLY');
  const privateProfile=evidence.profileIsolationVerified===true;
  const freshCiProfile=evidence.freshCiProfileVerified===true&&evidence.profileMode==='FRESH_GITHUB_CI_USER_DEFAULT'&&evidence.disposableCiOnly===true;
  if (!Number.isInteger(port) || port < 1 || port > 65535 || evidence.signatureVerified !== true || evidence.loopbackListenerVerified !== true || (!privateProfile&&!freshCiProfile) || !Number.isInteger(evidence.pid) || evidence.pid < 1) throw Error('VERIFIED_OWNED_CI_LAUNCH_REQUIRED');
  const model = rendererModel(input);
  const metadata = await versionEndpoint(port);
  const address = debuggerAddress(metadata.webSocketDebuggerUrl, port);
  const cdp = await CDP.open(address); let session;
  try {
    const targets = await cdp.command('Target.getTargets');
    const pages = targets.targetInfos?.filter(x => x.type === 'page' && typeof x.targetId === 'string');
    if (!pages?.length || pages.length > 32) throw Error('OWNED_CLIENT_RENDERER_NOT_AVAILABLE');
    const attached = await cdp.command('Target.attachToTarget',{targetId:pages[0].targetId,flatten:true});
    session = attached.sessionId;
    if (typeof session !== 'string' || session.length > 128) throw Error('OWNED_RENDERER_SESSION_INVALID');
    const read = async () => projectReadback(await cdp.command('Runtime.evaluate',{expression:READBACK,returnByValue:true,awaitPromise:false},session));
    const before = await read();
    const methods = [
      ['intlTimeZone','Emulation.setTimezoneOverride',{timezoneId:model.timeZone}],
      ['intlLocale','Emulation.setLocaleOverride',{locale:model.locale}],
      ['logicalCores','Emulation.setHardwareConcurrencyOverride',{hardwareConcurrency:model.logicalCores}],
    ];
    const operations = [];
    for (const [field,method,params] of methods) {
      try { await cdp.command(method,params,session); operations.push({field,status:'COMMAND_ACCEPTED'}); }
      catch { operations.push({field,status:'NOT_SUPPORTED_OR_REJECTED'}); }
    }
    const after = await read();
    const matches = {intlTimeZone:after.intlTimeZone===model.timeZone,intlLocale:after.intlLocale===model.locale,logicalCores:after.logicalCores===model.logicalCores};
    const changedFields = Object.keys(matches).filter(x => before[x] !== after[x]);
    return {schema:'hongai.official-renderer-model-probe.v1',generatedUtc:new Date().toISOString(),
      source:'SIGNED_OFFICIAL_CLIENT_RENDERER_VIA_PUBLIC_CDP',executionPlatform:process.platform,executionArchitecture:process.arch,
      launchIdentityVerified:true,ownLoopbackListenerVerified:true,temporaryCiProfileConfirmed:privateProfile,freshUncredentialedCiUserProfileConfirmed:freshCiProfile,profileMode:freshCiProfile?'FRESH_GITHUB_CI_USER_DEFAULT':'EXPLICIT_TEMPORARY_CI_PROFILE',
      coveredReadPaths:['navigator.hardwareConcurrency','Intl.DateTimeFormat().resolvedOptions().timeZone','Intl.DateTimeFormat().resolvedOptions().locale'],
      model,before,after,operations,matches,changedFields,
      rendererModelReadbackAccepted:Object.values(matches).every(Boolean)&&operations.every(x=>x.status==='COMMAND_ACCEPTED')&&changedFields.length>0,
      attachedAfterStartup:true,firstLaunchAllReadsCovered:false,nativeHardwareReadsCovered:false,nativeGraphicsEmulated:false,
      helperAndMcpReadsCovered:false,accountBusinessTested:false,fullEnvironmentAccepted:false,
      customerProfileRead:false,cookiesOrTokensRead:false,officialCodeModified:false,hostNetworkModified:false,
      limitations:['RENDERER_JS_OBSERVATIONS_ONLY','NO_NATIVE_SYSCTL_IOKIT_WMI_CPUID_OR_METAL_REPLACEMENT','INITIAL_DOCUMENT_MAY_HAVE_RUN_BEFORE_ATTACH','NO_TARGET_SERVICE_POLICY_OR_ACCOUNT_GUARANTEE']};
  } finally {
    if (session) { try { await cdp.command('Target.detachFromTarget',{sessionId:session}); } catch {} }
    cdp.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let code = 'PROBE_FAILED';
  try {
    const [port,profile,launch,out] = process.argv.slice(2);
    if (!out || process.argv.length!==6) throw Error('EXPLICIT_PROBE_ARGUMENTS_REQUIRED');
    const report = await probeRenderer(Number(port),JSON.parse(await readFile(profile,'utf8')),JSON.parse(await readFile(launch,'utf8')));
    await writeFile(out,JSON.stringify(report,null,2)+'\n',{flag:'wx'});
    console.log(JSON.stringify({rendererModelReadbackAccepted:report.rendererModelReadbackAccepted,fullEnvironmentAccepted:false}));
    if (!report.rendererModelReadbackAccepted) process.exitCode=2;
  } catch (error) {
    if (/^[A-Z0-9_]{1,100}$/.test(error.message)) code=error.message;
    console.error(JSON.stringify({status:'NOT_ACCEPTED',code})); process.exitCode=2;
  }
}
