(() => {
  'use strict';
  const $=id=>document.getElementById(id),choices=$('searchFieldChoices');
  let views=[];
  const common=['user.name','process.name','process.command_line','script.text','action','act','src','dst','query','url'];
  async function fields(){try{const d=await MS.getJSON('/api/detection/fields');const names=[...new Set([...common,...d.fields.map(f=>f.name.replace(/^field\./,''))])];choices.replaceChildren(...names.map(name=>new Option(name,name)));}catch{choices.replaceChildren(...common.map(name=>new Option(name,name)));}}
  $('conditionAdd').onclick=()=>{const field=$('conditionField').value.trim().toLowerCase(),value=$('conditionValue').value,op=$('conditionOp').value;
    if(!/^[a-zA-Z][a-zA-Z0-9_.@-]{0,63}$/.test(field)||!value){MS.toast('Choose a field and enter a value.','error');return;}
    setFieldChip({field,value,literal:true,negate:op==='not',mode:['prefix','contains'].includes(op)?op:undefined});
  };
  $('conditionValue').onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();$('conditionAdd').click();}};
  $('timePreset').onchange=()=>{if($('timePreset').value==='all'){$('fromBox').value='';$('toBox').value='';if($('logScope'))$('logScope').value='all';}else if(Number($('timePreset').value)){const w=MS.timeWindow(Number($('timePreset').value));$('fromBox').value=MS.localInput(w.from);$('toBox').value=MS.localInput(w.to);}loadLogs();};
  ['fromBox','toBox'].forEach(id=>$(id).addEventListener('input',()=>{$('timePreset').value='custom';}));
  $('timeClock').onchange=()=>loadLogs();
  const peer=new URLSearchParams(location.search).get('peer');
  if(peer){const p=document.createElement('p');p.id='sourceFilterBanner';p.textContent='Source: '+peer+' · filtering the original sender/connection';$('logPanel').prepend(p);}
  async function list(){try{views=await MS.getJSON('/api/search-views');$('savedSearch').replaceChildren(new Option('Choose saved search',''),...views.map(v=>new Option(`${v.name} (${v.scope})`,v.scope+':'+v.id)));}catch(e){$('savedSearchStatus').textContent=e.message;}}
  $('openSearch').onclick=()=>{const item=views.find(v=>v.scope+':'+v.id===$('savedSearch').value);if(item)location.assign('/?'+item.query);};
  $('saveSearch').onclick=async()=>{
    const fields=[{name:'name',label:'Search name'},{name:'scope',label:'Who can use it',type:'select',options:document.body.dataset.role==='admin'?[{value:'personal',label:'Only me'},{value:'shared',label:'Everyone (administrator-managed)'}]:[{value:'personal',label:'Only me'}]}];
    const form=await MS.form({title:'Save search view',fields,submit:'Save view'});if(!form)return;
    _syncUrl();const q=new URLSearchParams(location.search);for(const k of ['return','ids'])q.delete(k);
    if(q.has('time_preset')){q.delete('from');q.delete('to');}
    try{await MS.getJSON('/api/search-views',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({...form,query:q.toString()})});$('savedSearchStatus').textContent='View saved.';await list();}catch(e){$('savedSearchStatus').textContent=e.message;}
  };
  $('deleteSearch').onclick=async()=>{const item=views.find(v=>v.scope+':'+v.id===$('savedSearch').value);if(!item)return;if(!item.editable){MS.toast('Shared views are managed by administrators.','info');return;}if(!confirm('Delete this saved view? Logs are kept.'))return;try{await MS.getJSON('/api/search-views',{method:'DELETE',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:item.id,scope:item.scope})});await list();}catch(e){$('savedSearchStatus').textContent=e.message;}};
  fields();list();
})();
