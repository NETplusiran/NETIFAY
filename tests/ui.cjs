// Test the actual embedded functions with delayed API responses and a small modal stub.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const src = fs.readFileSync('netifay.py', 'utf8');
const js = src.split('<script nonce="__NONCE__">')[1].split('</script>')[0];
new Function(js);
function part(a,b){
  const first=js.indexOf(a), last=js.indexOf(b,first);
  assert(first>=0 && last>first, a);
  return js.slice(first,last);
}
const LANG='fa', S={}, _L=x=>x, esc=_L, ic=_L, fdate=_L, toast=()=>{}, renderTunnels=()=>{};
const btn={style:{},dataset:{}}, rows=[{value:'iran3080',checked:true},{value:'iran3081',checked:false}];
const $$=()=>rows, $=s=>s==='.mf .btn.p'?btn:null;
let cb, modal=(t,h,b)=>{cb=b[0].fn;return {}}, calls=0, busy=()=>{calls++};
eval(part('const RST=', 'async function renderOpt(')+
     '\nrestoreDialog("test",{tunnels:rows.map(x=>({name:x.value,status:"replace"}))})');
cb(btn);
assert.equal(calls,0);
rows[1].checked=true;
rows[1].onchange();
cb(btn);
assert.equal(calls,0);
cb(btn);
assert.equal(calls,1);
const pending=[], api=()=>new Promise(r=>pending.push(r));
const controls=eval(part('let listSequence=', 'function coreWarn(')+'\n({loadTunnels,stopTimer})');
(async()=>{
  const boot=js.slice(js.indexOf('/* ---------------- boot ---------------- */'));
  const checkBoot=new Function('api','S','renderOverview','renderTunnels','tab', `
    const $=()=>({classList:{add(){},remove(){}},style:{}}), $$=()=>[];
    const location={hostname:'localhost'},renderSecBar=()=>{},stopTimer=()=>{},setInterval=()=>0;
    const window={scrollTo(){}},loadOverview=()=>api('list'),loadTunnels=loadOverview;
    S.tab=tab;
    ${part('function showApp(', 'function renderSecBar(')}
    ${part('function go(tab', 'function verHtml(')}
    ${boot}
  `);
  for (const tab of ['overview','tunnels']) {
    let calls=0, renders=0;
    const render=()=>renders++;
    checkBoot(async()=>{calls++;return {tunnels:[],system:{}}}, {}, render,render,tab);
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(calls,1);
    assert.equal(renders,1);
  }
  const a=controls.loadTunnels(), b=controls.loadTunnels();
  pending[1]({tunnels:'new'});
  await b;
  pending[0]({tunnels:'old'});
  await a;
  assert.equal(S.tunnels,'new');
  const c=controls.loadTunnels();
  controls.stopTimer();
  pending[2]({tunnels:'previous tab'});
  await c;
  assert.equal(S.tunnels,'new');
  console.log('UI OK: single initial request, syntax, selection confirmation, response ordering and tab change');
})().catch(err=>{console.error(err);process.exitCode=1});

// Exercise the actual defaults and verify that invalid ranges abort submission.
const defaults = new Function('e','randTok',
  'const edit=true,clone=false;'+part('const f=e?{role:e.role','  if(clone){f.peer_ip=')+'return f;');
for(const role of ['iran','kharej']){
  for(const mode of ['gre','direct']){
    const edit = pool=>defaults({engine:'frp',role,mode,pool},()=>null);
    assert.equal(edit(0).pool,0);
    assert.equal(edit(undefined).pool,8);
  }
}
const bulk = new Function('S','$','_L','toast','renderSvcs',
  part('function addBulk()', 'function copyText(')+'return addBulk;');
const input = {value:''}, form = {ff:{services:[{port:3080,type:'tcp'}]}};
const add = bulk(form, sel=>sel==='#bulkPorts'?input:{value:'tcp'}, _L, toast, ()=>{});
for(const bad of ['4000-4200','4000-3999','4000,invalid','4000,65536','1.2e3','1.2','22']){
  input.value=bad;
  assert.equal(add(),false);
  assert.equal(input.value,bad);
  assert.equal(form.ff.services.length,1);
}
input.value='4000-4199,4000,3080';
assert.equal(add(),true);
assert.equal(form.ff.services.length,201);
assert.equal(input.value,'');
const submit = new Function('$','collect','clearAllErr','addBulk','validateForm',
  part('async function submitForm(', '/* ---------------- core ---------------- */')+'return submitForm;');
input.value='4000,invalid';
let validated=false;
submit(()=>input,()=>{},()=>{},add,()=>{validated=true;return false})({preventDefault(){}});
assert.equal(validated,false);
console.log('Form OK: FRP pool, atomic bulk entry, range bounds and submission');

for(const lang of ['fa','en','zh','ru']){
  const box={innerHTML:'old chart'};
  const render=new Function('LANG','S','$','esc',part('function renderTraffic()', 'function trChart(')+';renderTraffic()');
  render(lang,{trLang:lang,tr:{ready:false}},()=>box,x=>x);
  assert.match(box.innerHTML,/class="warnbox"/);
  assert.doesNotMatch(box.innerHTML,/undefined|old chart/);
}
for(const lang of ['fa','en','zh','ru']){
  const box={};
  const render=new Function('LANG','S','$','esc',part('function renderTraffic()', 'function trChart(')+';renderTraffic()');
  render(lang,{trLang:lang,tr:{ready:false,waiting_sample:true}},()=>box,x=>x);
  assert.match(box.innerHTML,/warnbox/);
  assert.doesNotMatch(box.innerHTML,/undefined/);
}
