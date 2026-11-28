export function acceptedCleanup(events,exitCode,signal=null){
  if(exitCode!==0||signal||events.some(x=>x.type==='error'))return false;
  if(events.length!==2||events[0].type!=='ready'||events[1].type!=='finished')return false;
  const endings=events.filter(x=>x.type==='finished');
  if(endings.length!==1)return false;
  const last=endings[0];
  return last.code==='OWNED_TEST_PROCESSES_STOPPED'||last.cleanupVerified===true;
}
