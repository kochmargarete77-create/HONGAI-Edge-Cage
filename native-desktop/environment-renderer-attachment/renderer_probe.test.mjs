import test from 'node:test';
import assert from 'node:assert/strict';
import {rendererModel,debuggerAddress,projectReadback,probeRenderer} from './renderer_probe.mjs';

const input = () => ({regional:{timeZone:'America/New_York',locale:'en-US'},hardware:{cpu:{logicalCores:4}}});
test('model uses only explicit supported renderer observations', () => {
  const model=rendererModel(input()); assert.deepEqual(model,{timeZone:'America/New_York',locale:'en-US',logicalCores:4});
  assert.ok(Object.isFrozen(model));
  for (const value of [null,{}, {...input(),hardware:{cpu:{logicalCores:0}}}, {...input(),regional:{timeZone:'../../x',locale:'en-US'}}]) assert.throws(()=>rendererModel(value),/SUPPORTED_RENDERER_MODEL_REQUIRED/);
});
test('CDP endpoint cannot leave the owned literal loopback port', () => {
  assert.equal(debuggerAddress('ws://127.0.0.1:34567/devtools/browser/ab-cd',34567),'ws://127.0.0.1:34567/devtools/browser/ab-cd');
  for (const value of ['ws://example.com:34567/devtools/browser/id','ws://localhost:34567/devtools/browser/id','ws://127.0.0.1:34568/devtools/browser/id','ws://u:p@127.0.0.1:34567/devtools/browser/id','ws://127.0.0.1:34567/devtools/page/id','ws://127.0.0.1:34567/devtools/browser/id?token=x']) assert.throws(()=>debuggerAddress(value,34567));
});
test('readback projects metadata and never includes page bodies or unrelated result fields', () => {
  const raw={logicalCores:4,intlTimeZone:'America/New_York',intlLocale:'en-US',navigatorLanguage:'en-US',platform:'MacIntel',unrelated:'do not export'};
  const result=projectReadback({result:{value:raw}}); assert.equal(result.logicalCores,4); assert.equal('unrelated' in result,false);
  assert.throws(()=>projectReadback({exceptionDetails:{},result:{value:raw}}));
  assert.throws(()=>projectReadback({result:{value:{...raw,logicalCores:undefined}}}));
});
test('no local customer client or unverified launcher is accepted', async () => {
  await assert.rejects(probeRenderer(0,input(),{}));
  await assert.rejects(probeRenderer(34567,input(),{pid:1,signatureVerified:false,profileIsolationVerified:true,loopbackListenerVerified:true}));
});
