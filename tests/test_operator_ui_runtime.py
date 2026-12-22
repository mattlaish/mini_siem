"""Execute operator interactions in Node without production services."""
from test_workflow_ui_runtime import node_test


def test_expired_session_halts_shared_fetch_and_background_callbacks():
    node_test(r'''
const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
const notices = [];
const origin = 'http://preview';
let requests = 0, callbacks = 0, status = 503;
const doc = {
  documentElement: {removeAttribute() {}},
  addEventListener() {}, dispatchEvent() {}, getElementById() { return null; },
  createElement() { return {setAttribute() {}, append(link) { this.link = link; }}; },
  querySelector() { return {prepend(box) { notices.push(box); }}; }
};
const ctx = {document: doc, location: {origin, href: origin + '/sources?q=fw', pathname: '/sources', search: '?q=fw'},
  URL, Headers, CustomEvent: class {}, window: {
    addEventListener() {},
    async fetch() { requests++; return {status}; }
  }
};
vm.runInNewContext(fs.readFileSync(process.argv[1] + '/static/app.js', 'utf8'), ctx);
const ms = ctx.window.MS;
(async () => {
  assert.equal((await ctx.window.fetch('/api/health')).status, 503);
  assert.equal(ms.sessionEnded, false);
  status = 401;
  await assert.rejects(ctx.window.fetch('/api/health'), e => e.status === 401);
  await assert.rejects(ctx.window.fetch('/api/collection'), e => e.status === 401);
  ms.background(() => callbacks++);
  assert.equal(requests, 2); assert.equal(callbacks, 0); assert.equal(notices.length, 1);
  assert.equal(notices[0].link.href, '/login?next=%2Fsources%3Fq%3Dfw');
})().catch(e => { console.error(e); process.exitCode = 1; });
''')


def test_shared_stage_order_colors_and_safe_return_destinations():
    node_test(r'''
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const s={window:{MS:{label:x=>x}},document:{addEventListener(){}},location:{origin:'http://preview'},URL,Date};
vm.runInNewContext(fs.readFileSync(process.argv[1]+'/static/workflow.js','utf8'),s);
const m=s.window.MS;
assert.equal(m.safeReturn(''),'');assert.equal(m.safeReturn('https://elsewhere.example/security-alerts'),'');
assert.equal(m.safeReturn('javascript:alert(1)'),'');assert.equal(m.safeReturn('/correlate?entity=alice'),'/correlate?entity=alice');
assert.equal(m.stateTone('READY'),'ok');assert.equal(m.stateTone('RUNNING'),'ok');assert.equal(m.stateTone('UNKNOWN'),'muted');
const html=m.stageHTML({stages:{forward:{state:'ready'},ioc:{state:'retrying'},reception:{state:'unknown'},rules:{state:'ready'},storage:{state:'buffering'}}});
const order=['Receiving','Saving','Detection','IOC checks','Forwarding'].map(x=>html.indexOf('>'+x+'<'));
assert.ok(order.every((x,i)=>x>=0&&(!i||x>order[i-1])));assert.match(html,/pill warn/);
''')


def test_settings_save_clears_only_saved_fields_and_failure_retains_draft():
    node_test(r'''
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const hooks={},timers=[],elements={};
function el(id=''){return {id,value:'',checked:false,disabled:false,type:'text',isConnected:true,children:[],handlers:{},dataset:{},classList:{contains(x){return x==='shown';}},
 append(...xs){this.children.push(...xs);},setAttribute(){},removeAttribute(){},addEventListener(k,fn){(this.handlers[k]??=[]).push(fn);},after(x){elements[x.id]=x;},
 querySelectorAll(){return this.controls||[];},querySelector(sel){return elements[sel.slice(1)]||null;}};}
const port=elements.listenPorts=el('listenPorts'),det=elements.ingDetection=el('ingDetection'),p=el('panel');p.dataset.section='sec-listen';p.controls=[port,det];
const body=el('body'),document={body,activeElement:null,querySelectorAll(){return [p];},getElementById(id){return elements[id];},createElement(){return el();},addEventListener(k,fn){(hooks[k]??=[]).push(fn);}};
let guard,ok=true;
const s={window:{MS:{guardDraft(fn){guard=fn;},confirmDiscard(){return true;}},fetch:async()=>({ok,clone(){return {json:async()=>ok?{ok:true}:{error:'Synthetic failure'}};}}),addEventListener(){}},document,
 location:{origin:'http://preview',pathname:'/setup',search:''},URL,URLSearchParams,Date,Map,Set,setTimeout(fn){fn();},setInterval(fn){timers.push(fn);return 1;},clearInterval(){}};
vm.runInNewContext(fs.readFileSync(process.argv[1]+'/static/workflow.js','utf8'),s);hooks.DOMContentLoaded[0]();
port.value='514';det.value='1';timers[0](); // asynchronous initial reads do not become user drafts
assert.equal(guard(),false);p.handlers.focusin[0]();port.value='1514';det.value='2';p.handlers.input[0]();assert.equal(guard(),true);
const event={target:{closest(){return {id:'ingSave'};}}};hooks.click.forEach(fn=>fn(event));
(async()=>{await s.window.fetch('/api/ingest-settings',{method:'POST'});assert.equal(guard(),true); // the port was not saved
port.value='514';p.handlers.input[0]();assert.equal(guard(),false);det.value='3';p.handlers.input[0]();ok=false;
await s.window.fetch('/api/ingest-settings',{method:'POST'});assert.equal(det.value,'3');assert.equal(guard(),true);
assert.equal(body.children[0].hidden,false);assert.match(body.children[0].children[0].textContent,/unsaved/);
})().catch(e=>{console.error(e);process.exitCode=1;});
''')


def test_health_auto_controls_every_scheduled_refresh_and_hidden_tabs_pause():
    node_test(r'''
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const source=fs.readFileSync(process.argv[1]+'/templates/health.html','utf8');
const code=source.split('\n').filter(line=>line.includes('setInterval(')).map(line=>line.slice(line.indexOf('setInterval('))).join('\n');
const timers=[];let calls=0;
const s={auto:false,document:{hidden:false},setInterval(fn){timers.push(fn);},MS:{background(fn){fn();}}};
for(const name of ['load','loadCapacity','loadDbFile','loadPostgresSecurity','loadArchiveStatus','loadDiagnostics','loadCollection'])s[name]=()=>{calls++;};
vm.runInNewContext(code,s);assert.ok(timers.length>=7);timers.forEach(fn=>fn());assert.equal(calls,0);
s.auto=true;s.document.hidden=true;timers.forEach(fn=>fn());assert.equal(calls,0);
s.document.hidden=false;timers.forEach(fn=>fn());assert.equal(calls,timers.length);
''')


def test_simulation_blocks_unapplied_editor_and_sends_current_applied_draft():
    node_test(r'''
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const src=fs.readFileSync(process.argv[1]+'/static/detection.js','utf8'),start=src.indexOf("    $('simulateRule').onclick=");
const code=src.slice(start,src.indexOf("\n  }\n  if($('testDraftTop'))",start));
const nodes={simulateRule:{},simulationEvent:{value:'{"EventID":4688}'},simulationSummary:{children:[],replaceChildren(){this.children=[];},append(x){this.children.push(x);}},simulationResult:{}};
let calls=0,sent;
const s={editorDirty:true,dirty:true,config:{rules:[{id:'current-draft'}]},$:id=>nodes[id],JSON,text:(tag,text)=>({textContent:text}),
 api:async(url,options)=>{calls++;sent=JSON.parse(options.body);return {findings:[],time_status:'valid'};},MS:{label:x=>x,alertSeverity:x=>x}};
vm.runInNewContext(code,s);
(async()=>{await nodes.simulateRule.onclick();assert.equal(calls,0);assert.match(nodes.simulationSummary.textContent,/No test was sent/);
s.editorDirty=false;await nodes.simulateRule.onclick();assert.equal(calls,1);assert.equal(sent.config.rules[0].id,'current-draft');
assert.match(nodes.simulationSummary.children[0].textContent,/unsaved draft/);
})().catch(e=>{console.error(e);process.exitCode=1;});
''')


def test_save_and_next_advances_only_after_confirmed_save():
    node_test(r'''
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const src=fs.readFileSync(process.argv[1]+'/static/alerts.js','utf8');
const code=src.slice(src.indexOf('  async function open(id)'),src.indexOf('  function save('));
const form={status:{value:'resolved',addEventListener(){}},outcome:{value:'true_positive'},assignee:{value:'analyst'},note:{value:'reviewed'},addEventListener(){},querySelectorAll(){return [{disabled:false}];}};
const nodes={aqForm:form,aqClose:{},aqOutcomeRow:{hidden:true},aqDrawer:{hidden:true,innerHTML:''},aqWrap:{classList:{add(){},remove(){}}}};
let resolveSave,saved=0;
const s={openId:null,drawerDirty:true,saving:false,canTriage:true,rows:[{id:1},{id:2}],PINNED:[],NEXT:{new:['resolved']},
 $:id=>nodes[id],syncUrl(){},esc:v=>String(v??''),status:a=>a.workflow_status||'new',occurrences:()=>1,select(){},
 MS:{confirmDiscard:()=>true,label:x=>x,alertSeverity:x=>x,timeHTML:()=>'',fmtTime:()=>'',toast(){},OUTCOMES:['true_positive']},
 api:async url=>({alert:{id:Number(url.split('/')[3]),severity:'warning',rule_name:'test',workflow_status:'new'},events:[]}),
 save:(id,body)=>{saved++;s.sent=body;return new Promise(r=>{resolveSave=r;});},load:async()=>{s.rows=[{id:2}];}};
vm.runInNewContext(code,s);
(async()=>{await s.open(1);s.drawerDirty=true;const task=form.onsubmit({preventDefault(){},target:form,submitter:{name:'next'}});
assert.equal(s.openId,1);assert.equal(s.saving,true);assert.equal(s.sent.outcome,'true_positive');
assert.equal(nodes.aqOutcomeRow.hidden,false);assert.equal(form.outcome.required,true);resolveSave();await task;assert.equal(saved,1);assert.equal(s.openId,2);assert.equal(s.drawerDirty,false);
})().catch(e=>{console.error(e);process.exitCode=1;});
''')
