import test from 'node:test';
import assert from 'node:assert/strict';
import {Writable} from 'node:stream';
import {once} from 'node:events';
import {helperControl,boundedCleanup} from './helper_control.mjs';

test('stop after a native helper exits cannot raise an unhandled pipe error',async()=>{
  let count=0;
  const pipe=new Writable({write(_chunk,_encoding,callback){const error=Error('simulated closed child stdin');error.code='EPIPE';callback(error);}});
  const control=helperControl(pipe,()=>count++);
  control.stop('stop\n');
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(control.failed,true);assert.equal(count,1);
  control.stop('stop\n');assert.equal(count,1);
});
test('normal stop is sent once and an already destroyed pipe is preserved',async()=>{
  let text='',errors=0;
  const pipe=new Writable({write(chunk,_encoding,callback){text+=String(chunk);callback();}});
  const done=once(pipe,'finish');const control=helperControl(pipe,()=>errors++);
  control.stop('stop\n');control.stop('stop\n');await done;
  assert.equal(text,'stop\n');assert.equal(errors,0);
  const ended=new Writable({write(_chunk,_encoding,callback){callback();}});ended.destroy();
  helperControl(ended,()=>errors++).stop('stop\n');assert.equal(errors,0);
});
test('cleanup waits keep real completion distinct from a deadline',async()=>{
  const result={code:2,signal:null};
  assert.equal(await boundedCleanup(Promise.resolve(result),1000),result);
  assert.equal(await boundedCleanup(new Promise(()=>{}),1),null);
});
