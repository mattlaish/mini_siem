(() => {
  'use strict';
  const $=id=>document.getElementById(id),esc=MS.escape,isAdmin=document.body.dataset.role==='admin';
  let data=null,busy=false,lastGood='',ownerDraft=new Map(),props={},propsLoaded=false;
  MS.guardDraft(()=>ownerDraft.size>0);
  function render(){
    if(!data)return;
    $('sourceStages').innerHTML=MS.stageHTML(data);
    const rates=data.rates||{};
    $('sourceRates').textContent=rates.available?['accepted','stored','rules','ioc','forward'].map(k=>`${{accepted:'Received',stored:'Saved',rules:'Detection',ioc:'IOC',forward:'Forwarding checks'}[k]}: ${rates.per_second[k]==null?'not confirmed':rates.per_second[k]+'/s'}`).join(' · ')+` · receive backlog ${rates.receive_backlog_change>=0?'+':''}${rates.receive_backlog_change} in ${rates.interval_seconds}s`:'Observed rates will appear after two fresh samples. CPU-only estimates are separate in System Health.';
    if(data.observation_warning)$('sourceRates').textContent+=' '+data.observation_warning;
    const delays=rates.last_completion_delay_seconds||{};
    if(Object.keys(delays).length)$('sourceRates').textContent+=' · Latest completed-event delays: '+Object.entries(delays).map(([k,v])=>MS.label(k)+' '+Number(v).toFixed(2)+'s').join(', ');
    const settings=data.settings;
    $('sourceSettings').textContent=settings.state==='applied'?'Saved collection settings are running.':settings.state==='restart_required'?'Saved changes await a collection-service restart'+(settings.pending_changes?': '+settings.pending_changes.map(MS.label).join(', '):'')+'.':'The running settings have not been confirmed. Check the listener heartbeat.';
    const wanted=settings.saved||{},count=wanted.processes>1?wanted.processes:(wanted.threads||1),saved=settings.saved_input?.source_assignments||{};
    if($('saveSourceOwners'))$('saveSourceOwners').disabled=settings.writable===false;
    if(settings.writable===false)$('sourceOwnerStatus').textContent='Staged settings are unavailable. Check System Health.';
    const filter=$('sourceFilter').value.trim().toLowerCase();
    const keyOf=s=>s.source.toLowerCase();
    const searchable=s=>{const p=props[keyOf(s)]||{};return [s.source,p.name||'',...(p.aliases||[]),...(p.tags||[])].join('\n').toLowerCase();};
    const rows=data.sources.filter(s=>searchable(s).includes(filter));
    $('sourceRows').innerHTML='<table><thead><tr><th>Source</th><th>Last received</th><th>Saving</th><th>Checks</th><th>State</th><th>Receive owner</th><th>Actions</th></tr></thead><tbody>'+rows.map(s=>{
      const selection=ownerDraft.has(s.source)?ownerDraft.get(s.source):(saved[s.source]??'auto');
      const choose=isAdmin?`<select data-owner="${esc(s.source)}" aria-label="Receive owner for ${esc(s.source)}"><option value="auto" ${selection==='auto'?'selected':''}>Automatic</option>${Array.from({length:count},(_,i)=>`<option value="${i}" ${Number(selection)===i&&selection!=='auto'?'selected':''}>Worker ${i+1}</option>`).join('')}</select>`:'';
      const logs='/?'+new URLSearchParams({peer:s.source,time_preset:'1440',clock:'received',return:location.pathname+location.search});
      const connection=s.connections?.length>1?` · <a href="/setup#sec-pollers">${s.connections.length} connections share this name</a>`:s.connection?` · <a href="/setup#sec-pollers">Connection ${s.connection.enabled?'on':'off'}</a>`:'';
      const p=props[keyOf(s)]||{};
      const label=p.name?`<strong>${esc(p.name)}</strong><br><span class="muted">${esc(s.source)}</span>`:esc(s.source);
      const aliases=p.aliases?.length?`<br><span class="muted">Also known as ${p.aliases.map(esc).join(', ')}</span>`:'';
      const tags=p.tags?.length?`<br>${p.tags.map(t=>`<span class="pill src-tag">${esc(t)}</span>`).join(' ')}`:'';
      const editLink=isAdmin?` · <button type="button" class="link-button" data-edit="${esc(s.source)}" aria-label="Edit name, aliases and tags of ${esc(s.source)}">Edit details</button>`:'';
      return `<tr><td>${label}${connection}${aliases}${tags}</td><td>${s.last_received_at?MS.timeHTML(s.last_received_at):'Not observed'}</td><td>${s.queued==null?'Unknown':Number(s.queued).toLocaleString()+' waiting'}${s.oldest_seconds?' · '+s.oldest_seconds+'s':''}</td><td>${['rules','ioc','forward'].map(k=>esc(MS.label(k))+': '+Number(s.checks?.[k]||0).toLocaleString()).join(' · ')}</td><td><span class="pill ${MS.stateTone(s.state)}">${esc(MS.label(s.state))}</span>${s.reason?'<br>'+esc(s.reason):''}${s.retry_at?'<br>Retry at '+MS.fmtTime(new Date(s.retry_at*1000).toISOString()):''}</td><td>${s.worker?'Running: '+s.worker:'Not confirmed'}${choose}</td><td><a href="${esc(logs)}">View logs</a>${s.source_type==='network'?' · <a href="/setup?source_ip='+encodeURIComponent(s.source)+'#sec-troubleshoot">Check delivery</a>':''}${editLink}</td></tr>`;
    }).join('')+'</tbody></table>'+(!rows.length?'<p>No matching sources. Connect a source or check the filter. Older sources become visible when they next submit input.</p>':'');
    $('sourceRows').querySelectorAll('[data-owner]').forEach(el=>el.onchange=()=>{ownerDraft.set(el.dataset.owner,el.value==='auto'?'auto':Number(el.value));});
    $('sourceRows').querySelectorAll('[data-edit]').forEach(el=>el.onclick=()=>editDetails(el.dataset.edit));
    const failures=data.failures||[];
    $('sourceFailures').innerHTML=data.work_available===false?'<p>Event-check failures could not be checked.</p>':failures.length?failures.map(f=>`<p><strong>${esc(f.source)} · ${esc(f.stage)}</strong>: ${esc(f.reason)} · ${f.attempts} attempt(s) · retry ${MS.fmtTime(new Date(f.retry_at*1000).toISOString())} · <a href="/?ids=${f.log_id}">Original event #${f.log_id}</a> · <a href="/health">Check service health</a></p>`).join(''):'<p>No failed event-check rows in the current observation. Source-specific save errors appear in the source list.</p>';
    const loads={};data.sources.forEach(s=>{if(s.worker)loads[s.worker]=(loads[s.worker]||0)+(s.queued||0);});
    $('sourceWorkers').innerHTML='<h3>Workers</h3>'+data.workers.map(w=>`<p>${esc(w.name)} · ${w.alive?'Active':'Heartbeat overdue'}${w.name.startsWith('ingest:')?' · '+(loads[Number(w.name.split(':')[1])+1]||0)+' source events waiting':''}${w.reason?' · '+esc(w.reason):''}</p>`).join('');
  }
  async function loadProps(){
    try{props=(await MS.getJSON('/api/sources/properties')).properties||{};propsLoaded=true;}catch(e){/* retry on next refresh */}
  }
  async function editDetails(source){
    const p=props[source.toLowerCase()]||{};
    const form=await MS.form({title:'Details for '+source,submit:'Save details',fields:[
      {name:'name',label:'Name',value:p.name||'',placeholder:'e.g. Head office firewall'},
      {name:'aliases',label:'Aliases (comma-separated)',value:(p.aliases||[]).join(', '),placeholder:'e.g. fw01, fw01.corp.example'},
      {name:'tags',label:'Tags (comma-separated)',value:(p.tags||[]).join(', '),placeholder:'e.g. firewall, production'}]});
    if(!form)return;
    try{
      const split=v=>v.split(',').map(x=>x.trim()).filter(Boolean);
      const saved=await MS.getJSON('/api/sources/properties',{method:'PUT',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({source,name:form.name.trim(),aliases:split(form.aliases),tags:split(form.tags)})});
      if(saved.properties)props[saved.source]=saved.properties;else delete props[saved.source];
      MS.toast(saved.properties?'Saved details for '+source:'Cleared details for '+source,'success');
      render();
    }catch(e){MS.toast(e.message,'error');}
  }
  async function load(manual=false){if(busy)return;busy=true;try{
    if(!propsLoaded)await loadProps();
    data=await MS.getJSON('/api/collection');lastGood=MS.fmtTime(data.observed_at);$('sourcesUpdated').textContent='Updated '+lastGood;
    if(manual||!$('sourceRows').contains(document.activeElement))render();
  }catch(e){$('sourcesUpdated').textContent=e.message+(lastGood?' · Showing observations from '+lastGood:'');}finally{busy=false;}}
  $('sourceFilter').value=new URLSearchParams(location.search).get('q')||'';
  $('sourceFilter').oninput=()=>{const u=new URLSearchParams(location.search);if($('sourceFilter').value)u.set('q',$('sourceFilter').value);else u.delete('q');history.replaceState({},'',location.pathname+(u.size?'?'+u:''));render();};$('sourcesRefresh').onclick=()=>load(true);
  if($('saveSourceOwners'))$('saveSourceOwners').onclick=async()=>{const b=$('saveSourceOwners');b.disabled=true;try{
    if (!ownerDraft.size) return;
    const submitted = new Map(ownerDraft);
    const assignment_changes = Object.fromEntries(Array.from(submitted, ([source, worker]) =>
      [source, worker === 'auto' ? null : worker]));
    await MS.getJSON('/api/ingest-settings', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({assignment_changes})
    });
    for (const [source, worker] of submitted) {
      if (ownerDraft.get(source) === worker) ownerDraft.delete(source);
    }
    $('sourceOwnerStatus').textContent='Staged. Restart the log collection service, then confirm these owners are running.';await load(true);
  }catch(e){$('sourceOwnerStatus').textContent=e.message;}finally{b.disabled=false;}};
  loadProps().then(()=>load());setInterval(()=>{if(!document.hidden)MS.background(load);},15000);
})();
