/* Shared operator states, incident windows and Settings draft protection. */
(() => {
  'use strict';
  const MS = window.MS;
  const esc = v => String(v ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  MS.escape = esc;
  MS.stateTone = state => {
    const v=String(state||'unknown').toLowerCase();
    return ['ready','healthy','running','pass','applied','complete','receiving','verified'].includes(v)?'ok'
      : ['retrying','blocked','failed','connection_failed','delayed','restart_required'].includes(v)?'warn':'muted';
  };
  MS.stageHTML = data => '<div class="stage-flow">'+['reception','storage','rules','ioc','forward'].filter(stage=>data.stages?.[stage]).map(stage=>{const s=data.stages[stage];return (
    `<div class="stage-step"><strong>${esc({reception:'Receiving',storage:'Saving',rules:'Detection',ioc:'IOC checks',forward:'Forwarding'}[stage]||stage)}</strong><span class="pill ${MS.stateTone(s.state)}">${esc(MS.label(s.state))}</span>${s.pending!=null?`<span>${Number(s.pending).toLocaleString()} waiting${s.oldest_seconds?' · oldest '+Math.round(s.oldest_seconds)+'s':''}</span>`:''}</div>`);}).join('')+'</div>'+(data.work_sampled_at?'<p class="muted">Event checks sampled '+esc(MS.fmtTime(data.work_sampled_at))+'</p>':'')+(data.work_available===false?'<p class="muted">Event-check progress could not be confirmed.</p>':'')+(data.partial?'<p class="muted">Only part of the source list is shown; totals may be incomplete.</p>':'');
  MS.localInput = iso => {
    const d=new Date(iso);if(Number.isNaN(d.getTime()))return '';
    return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,19);
  };
  MS.timeWindow = (minutes, end=new Date()) => ({from:new Date(end.getTime()-minutes*60000).toISOString(),to:end.toISOString()});
  MS.timeOptions = '<option value="custom">Fixed dates</option><option value="15">Last 15 minutes</option><option value="60">Last hour</option><option value="1440">Last 24 hours</option><option value="10080">Last 7 days</option>';
  MS.incidentLink = (path, params) => path+'?'+new URLSearchParams(params);
  MS.safeReturn = value => {
    if(!value)return '';
    try {const u=new URL(value,location.origin);return u.origin===location.origin&&['/security-alerts','/sources','/','/correlate','/detection-rules'].includes(u.pathname)?u.pathname+u.search:'';}catch{return '';}
  };
  MS.markSettingsError=(panel,message)=>{
    if(!panel)return;
    const known=[[/detection_workers/i,'ingDetection'],[/spool_max_bytes/i,'ingBuffer'],[/source.assignment/i,'ingAssignments'],[/\bthreads\b/i,'ingThreads'],[/\bprocesses\b/i,'ingProcesses'],[/token[ _-]?url/i,'pTokenUrl'],[/client[ _-]?id/i,'pClientId'],[/events_url/i,'pEventsUrl']];
    const entry=known.find(([pattern,id])=>pattern.test(message)&&panel.querySelector('#'+id));if(!entry)return;
    const input=panel.querySelector('#'+entry[1]);let note=document.getElementById(entry[1]+'Error');
    if(!note){note=document.createElement('span');note.id=entry[1]+'Error';note.className='field-help warn';note.setAttribute('role','alert');input.after(note);}
    note.textContent=message;input.setAttribute('aria-invalid','true');
    input.addEventListener('input',()=>{note.textContent='';input.removeAttribute('aria-invalid');},{once:true});
  };
  document.addEventListener('DOMContentLoaded',()=>{
    const ret=MS.safeReturn(new URLSearchParams(location.search).get('return')||'');
    if(ret){const a=document.createElement('a');a.href=ret;a.className='workflow-return';a.textContent='← Return to previous work';document.getElementById('main')?.prepend(a);}
    if(location.pathname!=='/setup')return;
    const panels=[...document.querySelectorAll('.panel[data-section]')],dirty=new Set(),before=new Map();
    const bar=document.createElement('div');bar.className='settings-draft-bar';bar.hidden=true;bar.setAttribute('role','status');
    const message=document.createElement('span'),discard=document.createElement('button');discard.type='button';discard.textContent='Discard changes in this section';bar.append(message,discard);document.body.append(bar);
    const controls=p=>[...p.querySelectorAll('input,select,textarea')].filter(el=>el.type!=='file');
    const state=p=>controls(p).map(el=>({el,value:el.value,checked:el.checked}));
    const changed=p=>{const old=before.get(p)||[];return old.some(s=>s.el.isConnected&&(s.el.value!==s.value||s.el.checked!==s.checked));};
    const paint=()=>{for(const p of panels){if(changed(p))dirty.add(p);else dirty.delete(p);}bar.hidden=!dirty.size;message.textContent=`${dirty.size} section(s) have unsaved input. Use the Save/Add button in each section. `;};
    panels.forEach(p=>{before.set(p,state(p));p.addEventListener('focusin',()=>{if(!dirty.has(p))before.set(p,state(p));});['input','change'].forEach(name=>p.addEventListener(name,paint));});
    MS.guardDraft(()=>{paint();return dirty.size>0;});
    // Accept only confirmed successful writes to settings owned by the open
    // panel. Server errors and unrelated background writes never clear drafts.
    const originalFetch=window.fetch;
    let lastButton='';
    document.addEventListener('click',e=>{const b=e.target.closest('button');if(b){lastButton=b.id;setTimeout(paint,0);}},true);
    document.addEventListener('submit',e=>{if(e.submitter?.id)lastButton=e.submitter.id;},true);
    const saveFields={savePortsBtn:/^listenPorts$/,ingSave:/^ing(Processes|Threads|Buffer|Detection|Assignments)$/,
      addPollerBtn:/^p/,addBtn:/^f/,profSaveBtn:/^prof/,aliasSaveBtn:/^alias/,frSaveBtn:/^fr/,tkSaveBtn:/^tk/,
      akCreateBtn:/^ak/,addUserBtn:/^u/,saveIdleBtn:/^idle/,pwBtn:/^pw/};
    const groups={
      'sec-listen':['/api/listen-ports','/api/ingest-settings'], 'sec-pollers':['/api/pollers'],
      'sec-forwarding':['/api/forwarders'], 'sec-receiver':['/api/ingest/keys'],
      'sec-ticket':['/api/tickets/config'], 'sec-mapping':['/api/profiles'],
      'sec-users':['/api/users','/api/idle-timeout'],
      'sec-aliases':['/api/search-aliases'], 'sec-account':['/api/users/password'],
      'sec-fieldrows':['/api/field-rows'],
    };
    window.fetch=async function(input,options){
      const intent=lastButton, panel=panels.find(p=>p.classList.contains('shown'));
      lastButton='';
      const submitted=panel?state(panel):[];
      const response=await originalFetch.apply(this,arguments);
      const method=String(options?.method||input?.method||'GET').toUpperCase();
      let url;try{url=new URL(typeof input==='string'?input:input.url,location.origin);}catch{return response;}
      if(url.origin===location.origin&&method==='GET'&&response.ok)setTimeout(()=>{for(const p of panels)if(!dirty.has(p))before.set(p,state(p));},0);
      if(url.origin===location.origin&&['POST','PUT','DELETE','PATCH'].includes(method)&&!url.pathname.endsWith('/test')){
        let body;try{body=await response.clone().json();}catch{return response;}
        if(!response.ok||body.error||body.ok===false){MS.markSettingsError(panel,String(body.error||'Settings could not be saved.'));return response;}
        if(!body.error&&body.ok!==false){const matchesGroup=panel&&(groups[panel.dataset.section]||[]).some(prefix=>url.pathname===prefix||url.pathname.startsWith(prefix+'/'));
          // Only the fields the clicked save button owns become clean; an unknown
          // request (background save, other form) leaves unsaved edits flagged.
          const fieldPattern=saveFields[intent];
          if(matchesGroup&&fieldPattern){
            setTimeout(()=>{const old=before.get(panel)||[];for(const item of old){if(fieldPattern.test(item.el.id)){const sent=submitted.find(s=>s.el===item.el);if(sent&&(item.el.value===sent.value||item.el.value==='')){item.value=item.el.value;item.checked=item.el.checked;}}}paint();},0);
          }}
      }
      return response;
    };
    // Initial asynchronous reads establish baselines only before any edit.
    discard.onclick=()=>{const p=panels.find(p=>p.classList.contains('shown'));if(!p||!dirty.has(p)||!MS.confirmDiscard(true))return;for(const s of before.get(p)||[]){s.el.value=s.value;s.el.checked=s.checked;}dirty.delete(p);paint();};
    const baseline=setInterval(()=>{for(const p of panels)if(!dirty.has(p))before.set(p,state(p));},1000);
    window.addEventListener('pagehide',()=>clearInterval(baseline),{once:true});
    document.addEventListener('click',e=>{const a=e.target.closest('[data-target]');if(a)setTimeout(paint,0);});
    const source=new URLSearchParams(location.search).get('source_ip');if(source&&document.getElementById('troubleSourceIp'))document.getElementById('troubleSourceIp').value=source;
  });
})();
