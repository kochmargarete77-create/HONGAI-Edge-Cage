// A child may exit between the readiness error and a stop write. Keep that
// asynchronous pipe error inside the diagnostic lifecycle instead of losing
// the entire evidence report to an unhandled EPIPE.
export function helperControl(pipe, onError){
  let failed=false;
  const fail=()=>{if(!failed){failed=true;onError();}};
  pipe.on('error',fail);
  return {stop(message=''){
    if(pipe.destroyed||pipe.writableEnded||!pipe.writable)return;
    try{pipe.end(message);}catch{fail();}
  },get failed(){return failed;}};
}

export async function boundedCleanup(closed,milliseconds){
  let timer;
  try{return await Promise.race([closed,new Promise(resolve=>{timer=setTimeout(()=>resolve(null),milliseconds);})]);}
  finally{clearTimeout(timer);}
}
