import test from 'node:test';
import assert from 'node:assert/strict';
import {acceptedCleanup,acceptedBaselineLaunch} from './launch_protocol.mjs';
test('only a unique successful native termination is accepted',()=>{
  assert.equal(acceptedCleanup([{type:'ready'},{type:'finished',code:'OWNED_TEST_PROCESSES_STOPPED'}],0),true);
  assert.equal(acceptedCleanup([{type:'ready'},{type:'finished',cleanupVerified:true}],0),true);
  assert.equal(acceptedCleanup([{type:'ready'},{type:'error',code:'DEFAULT_PROFILE_CREATED'},{type:'finished',cleanupVerified:true}],3),false);
  assert.equal(acceptedCleanup([{type:'ready'},{type:'error'},{type:'finished',cleanupVerified:true}],0),false);
  assert.equal(acceptedCleanup([{type:'finished',cleanupVerified:false}],0),false);
  assert.equal(acceptedCleanup([{type:'finished',cleanupVerified:true}],2),false);
  assert.equal(acceptedCleanup([{type:'finished',cleanupVerified:true},{type:'finished',cleanupVerified:true}],0),false);
  assert.equal(acceptedCleanup([{type:'finished',cleanupVerified:true}],0,'SIGTERM'),false);
  assert.equal(acceptedCleanup([{type:'ready'},{type:'ready'},{type:'finished',cleanupVerified:true}],0),false);
  assert.equal(acceptedCleanup([{type:'finished',cleanupVerified:true},{type:'ready'}],0),false);
});
test('normal-startup baseline cannot be confused with a renderer probe',()=>{
  const baseline={type:'ready',startupBaselineOnly:true,signatureVerified:true,pid:42,startupObservedSeconds:30,stableOfficialProcessObserved:true,loopbackListenerVerified:false};
  assert.equal(acceptedBaselineLaunch(baseline),true);
  for(const change of [{startupBaselineOnly:false},{signatureVerified:false},{pid:0},{pid:'42'},{startupObservedSeconds:0},{stableOfficialProcessObserved:false},{loopbackListenerVerified:true},{type:'finished'}]){
    assert.equal(acceptedBaselineLaunch({...baseline,...change}),false);
  }
});
