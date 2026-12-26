const test = require('node:test');
const assert = require('node:assert/strict');
const correlate = require('./correlate.js');
function login(sec, result='failed') {
  return {time:new Date(sec*1000).toISOString().replace('.000',''),
    host:'test',user:'alex',ip:'192.0.2.5',result};
}
const failed = [0,10,20,30,40].map(s=>login(s));
const count = rows => correlate(rows).alerts.length;
test('sort input and include exactly 120 seconds', () =>
  assert.equal(count([login(120,'accepted'), ...failed]),1));
test('expire older events',()=>assert.equal(count([...failed,login(121,'accepted')]),0));
test('ignore earlier success',()=>assert.equal(count([login(-1,'accepted'),...failed]),0));
for(const key of ['host','user','ip']) test('separate by '+key,()=>
  assert.equal(count([...failed,{...login(50,'accepted'),[key]:'other'}]),0));
test('reset after success',()=>assert.equal(count([...failed,login(50,'accepted'),login(51,'accepted')]),1));
test('reject invalid dates',()=>assert.throws(()=>correlate([{...login(0),time:'2026-02-31T12:00:00Z'}])));
test('no events',()=>assert.equal(count([]),0));
