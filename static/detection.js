(() => {
  'use strict';
  const $ = id => document.getElementById(id), root=$('detectionApp'), editable=root.dataset.edit==='yes';
  let config, savedConfig, editingRule, editingObject, dirty=false, editorDirty=false;
  MS.guardDraft(()=>dirty||editorDirty);
  ['ruleForm','objectForm'].forEach(id=>{
    if($(id))['input','change'].forEach(event=>$(id).addEventListener(event,()=>{editorDirty=true;changeSummary();}));
  });
  const csv=s=>s.split(',').map(v=>v.trim()).filter(Boolean);
  const DAYS=['Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'];
  // Field picker: every field a custom condition accepts, with what it holds.
  const FIELD_HELP={
    'process.name':'Program file name, for example cmd.exe (Windows activity)',
    'process.path':'Full path of the program started (Windows activity)',
    'process.command_line':'Full command line of the program started (Windows activity)',
    'process.parent.name':'Program that started it, for example w3wp.exe (Windows activity)',
    'process.parent.path':'Full path of the program that started it (Windows activity)',
    'user.name':'Account that ran it (Windows activity)',
    'user.creator.sid':'Security ID of the account that started the program (Windows activity)',
    'user.target.sid':'Security ID of the account the program runs as (Windows activity)',
    'script.text':'PowerShell script text, from event 4104 (Windows activity)',
    'host.name':'Name of the reporting Windows host (Windows activity)',
    'event.id':'Windows event ID: 4688, Sysmon 1 or 4104 (Windows activity)',
    'event.kind':'process_creation or script_execution (Windows activity)',
    'event.provider':'Event provider, for example Microsoft-Windows-Security-Auditing (Windows activity)',
    'event.channel':'Windows log channel, for example Security (Windows activity)',
    'message':'Original log message text (all log sources)',
    'source.ip':'Address the log was received from (all log sources)',
    'event.severity':'Log severity, for example warning (all log sources)',
    'app.name':'Application tag in the log, for example sshd (all log sources)',
    'log.format':'How the log was parsed, for example syslog or json (all log sources)'
  };
  const EXTRACTED=/^field\.[A-Za-z0-9_.@-]{1,64}$/;
  const LOCAL_TZ=(()=>{try{return Intl.DateTimeFormat().resolvedOptions().timeZone||'UTC';}catch{return 'UTC';}})();
  const TIME_ZONES=(()=>{try{return new Set(['UTC',...Intl.supportedValuesOf('timeZone')]);}catch{return new Set();}})();
  const ROLE_HELP={web_server:'Web server (Java or Apache): the web-server rule watches java.exe and httpd.exe only on hosts with this role'};
  function fillLists(extracted=[]){
    const fields=$('conditionFieldList');
    if(fields){fields.replaceChildren();Object.entries(FIELD_HELP).concat(extracted.map(f=>[f.name,`Found in recent logs (${f.count.toLocaleString()} values)`])).forEach(([v,l])=>{const o=document.createElement('option');o.value=v;o.label=l;fields.append(o);});}
    const zones=$('timeZoneList');
    if(zones&&!zones.children.length)TIME_ZONES.forEach(z=>{const o=document.createElement('option');o.value=z;zones.append(o);});
  }
  function fieldHint(el,help,extracted){
    const v=el.value.trim(),known=FIELD_HELP[v],ok=known||EXTRACTED.test(v);
    help.textContent=known||(extracted.has(v)?'Field found in recent logs':ok?'Source-specific field; check it appears in your logs':'Choose a field from the list, or type field. followed by a source field name');
    help.classList.toggle('warn',!ok);el.setCustomValidity(ok?'':'Unsupported field');
  }
  function zoneHint(el,help){
    const v=el.value.trim(),ok=!TIME_ZONES.size||TIME_ZONES.has(v);
    help.textContent=ok?`Your browser's time zone is ${LOCAL_TZ}.`:'Not a time zone this browser recognises. Check the spelling, for example Asia/Taipei; the server checks it when you save.';
    help.classList.toggle('warn',!ok);
  }
  const knownRoles=()=>[...new Set(['web_server',...config.hosts.flatMap(h=>h.roles||[]),...config.rules.map(r=>r.required_role).filter(Boolean)])];
  let extractedFields=new Set();
  const ruleName=rule=>rule.name===rule.id.split('_').map(word=>word.charAt(0).toUpperCase()+word.slice(1)).join(' ')?MS.label(rule.id):rule.name;
  function choices(parent,key,label,selected,options){
    const group=document.createElement('fieldset'),legend=document.createElement('legend');
    legend.textContent=label;group.append(legend);group.disabled=!editable;
    options.forEach(([value,name])=>{const wrap=document.createElement('label'),box=document.createElement('input');box.type='checkbox';box.name=key;box.value=value;box.checked=(selected||[]).map(String).includes(String(value));wrap.style.cssText='display:flex;flex-direction:row;align-items:center;gap:8px';wrap.append(box,document.createTextNode(name));group.append(wrap);});
    parent.append(group);
  }
  function objectValue(form,key,type){
    if(key==='roles')return [...new Set([...form.querySelectorAll('[name="roles"]:checked')].map(el=>el.value).concat(csv(value(form,'roles_other'))))];
    if(key==='weekdays'||key==='expected_sources')return [...form.querySelectorAll('[name="'+key+'"]:checked')].map(el=>key==='weekdays'?Number(el.value):el.value);
    return type==='bool'?form.elements.namedItem(key).checked:type==='number'?Number(value(form,key)):type==='ints'?csv(value(form,key)).map(Number):type==='list'?csv(value(form,key)):value(form,key);
  }
  const text=(tag,value)=>{const e=document.createElement(tag);e.textContent=value;return e;};
  const status=(value,error=false)=>{$('detectStatus').textContent=value;$('detectStatus').className=error?'detect-error':'';};
  async function api(url, options={}) {
    const r=await fetch(url,options);let d;
    try {d=await r.json();} catch {throw new Error(`Request failed (${r.status})`);}
    if(!r.ok) throw new Error(MS.settingError(d.error||`Request failed (${r.status})`));
    return d;
  }
  function button(label,action,parent,write=false){const b=text('button',label);b.type='button';b.disabled=write&&!editable;b.onclick=action;parent.append(b);return b;}
  function changeSummary(){
    const el=$('detectChanges');if(!el||!config)return;
    const names=[];for(const section of ['rules','hosts','schedules','exceptions']){
      const old=new Map((savedConfig?.[section]||[]).map(x=>[x.id||x.hostname,JSON.stringify(x)]));
      for(const row of config[section]||[]){const key=row.id||row.hostname;if(old.get(key)!==JSON.stringify(row))names.push(row.name||key);old.delete(key);}for(const key of old.keys())names.push('Removed '+key);
    }
    el.textContent=(editorDirty?'Open editor has unapplied changes. Apply to draft before testing or saving. ':'')+(names.length?'Unsaved: '+names.join(', '):'Saved version is shown.');
  }
  function draft(){dirty=true;status(`Unsaved changes. Choose Save changes to apply them.`);changeSummary();render();}
  function input(parent,key,label,value,type='text',options=null){
    const wrap=text('label',label),el=document.createElement(options?'select':'input');el.name=key;
    if(options)options.forEach(v=>{const o=text('option',typeof v==='object'?v.label:MS.label(v));o.value=typeof v==='object'?v.value:v;el.append(o);});else el.type=type;
    if(type==='checkbox')el.checked=Boolean(value);else el.value=Array.isArray(value)?value.join(', '):(value??'');
    if(type==='number'){el.min='1';el.max=key==='threshold'?'10000':'86400';}
    el.disabled=!editable;wrap.append(el);parent.append(wrap);return el;
  }
  const value=(form,key)=>form.elements.namedItem(key).value.trim();
  function renderRules(){
    const body=$('ruleRows');if(!body)return;body.replaceChildren();
    config.rules.forEach((r,i)=>{
      const tr=document.createElement('tr');[ruleName(r),r.kind==='match'?`Custom · ${r.scope==='all'?'all log sources':'Windows activity'}`:MS.label(r.kind),MS.alertSeverity(r.severity)].forEach(v=>tr.append(text('td',v)));
      const enabled=document.createElement('td'),box=document.createElement('input');box.type='checkbox';box.checked=r.enabled;box.disabled=!editable;box.setAttribute('aria-label',`Enable ${r.name}`);box.onchange=()=>{r.enabled=box.checked;draft();};enabled.append(box);tr.append(enabled);
      const controls=document.createElement('td');button('Edit',()=>editRule(i),controls,true);
      if(r.kind==='match')button('Delete draft rule',()=>{config.rules.splice(i,1);draft();},controls,true);
      tr.append(controls);body.append(tr);
    });
  }
  function condition(c={field:'process.name',op:'equals',value:'cmd.exe'}){
    const row=document.createElement('div');row.className='detect-condition';
    const field=document.createElement('input');field.dataset.key='field';field.value=c.field;field.required=true;field.maxLength=70;field.setAttribute('list','conditionFieldList');field.setAttribute('aria-label','Log field to check; use field.name for a source-specific field');row.append(field);
    const help=text('small','');help.className='field-help';field.addEventListener('input',()=>fieldHint(field,help,extractedFields));fieldHint(field,help,extractedFields);
    const op=document.createElement('select');op.dataset.key='op';['equals','contains','glob'].forEach(v=>{const o=text('option',({equals:'is exactly',contains:'contains',glob:'matches a pattern (* or ?)'}[v]));o.value=v;op.append(o);});op.value=c.op;op.setAttribute('aria-label','How to match');row.append(op);
    const val=document.createElement('input');val.value=c.value;val.required=true;val.maxLength=1024;val.dataset.key='value';val.setAttribute('aria-label','Condition value');row.append(val);button('Remove',()=>row.remove(),row,true);row.append(help);$('conditionRows').append(row);
  }
  function editRule(i,isNew=false){
    if(!MS.confirmDiscard(editorDirty))return;editorDirty=false;
    editingRule={i,isNew};const r=config.rules[i],p=$('ruleFields');p.replaceChildren();$('conditionRows').replaceChildren();
    const reference=input(p,'id','Rule reference',r.id,'hidden');reference.parentElement.hidden=true;input(p,'name','Name',r.name);
    const severity=input(p,'severity',r.id==='nxlog_severity_event'?'Severity (source-event severity is preserved)':'Severity',r.severity,'text',['critical','error','warning','notice','informational']);
    [...severity.options].forEach(option=>{option.textContent=MS.alertSeverity(option.value);});
    if(r.id==='web_server_shell'||r.id==='nxlog_severity_event')severity.disabled=true;
    if('threshold'in r){input(p,'threshold','Number of matching events',r.threshold,'number');input(p,'window_seconds','Within this many seconds',r.window_seconds,'number');}
    if(r.kind==='web_shell'){const mode=input(p,'child_match','Alert on',r.child_match||'listed','text',['any','listed']);mode.options[0].textContent='Any program except approved exclusions (recommended)';mode.options[1].textContent='Only the programs listed below';}
    if('required_role'in r){const roles=[...new Set([...knownRoles(),r.required_role])];input(p,'required_role','Required host role',r.required_role,'text',roles.map(v=>({value:v,label:ROLE_HELP[v]?`${v} — ${ROLE_HELP[v].split(':')[0]}`:v})));}
    ['parents','scoped_parents','excluded_children','children'].forEach(k=>{if(k in r)input(p,k,({parents:'Web server programs',scoped_parents:'Programs that require a host role',required_role:'Required host role',excluded_children:'Approved programs to exclude',children:'Programs to watch (listed mode only)'}[k]||k.replaceAll('_',' '))+' (comma-separated)',r[k]);});
    if(r.kind==='match'){const scope=input(p,'scope','Applies to',r.scope||'windows','text',['windows','all']);scope.options[0].textContent='Windows program and script activity';scope.options[1].textContent='All log sources';}
    if(r.kind!=='builtin'){
      input(p,'correlationWindow','Correlation seconds (blank for separate alerts)',r.correlation?.window_seconds ?? '', 'number');
      input(p,'correlationNewOnly','Create a separate alert after review',r.correlation?.new_only, 'checkbox');
      input(p,'correlationAllowMissingSession','Allow missing session (relaxed syslog deduplication)',r.correlation?.allow_missing_session, 'checkbox');
      input(p,'correlationIncludeSource','Include source/collector identity in deduplication',r.correlation?.include_source, 'checkbox');
      for(const role of ['actor','target','session','operation']){
        const field=input(p,'correlation_'+role,MS.label(role)+' identity field',r.correlation?.fields?.[role] || '');
        field.setAttribute('list','conditionFieldList');
      }
    }
    $('addCondition').hidden=r.kind!=='match';
    $('advancedRule').hidden=r.kind!=='match';
    $('advancedRule').open=Boolean(r.predicate);
    $('advancedPredicate').value=r.predicate?JSON.stringify(r.predicate,null,2):'';
    $('ruleExclusions').hidden=r.kind!=='match';
    $('ruleExclusions').open=false;
    $('ruleExclusionsJSON').value=r.rule_exclusions?JSON.stringify(r.rule_exclusions,null,2):'';
    $('executionRule').hidden=r.kind!=='match';
    $('executionRule').open=Boolean(r.execution);
    $('ruleExecutionJSON').value=r.execution?JSON.stringify(r.execution,null,2):'';
    initMdBuilders(r);
    if(r.kind==='match')(r.conditions||[]).forEach(condition);
    $('ruleEditor').hidden=false;$('ruleEditor').scrollIntoView({behavior:'smooth'});
  }
  function renderObjects(){
    [['hosts','hostRows'],['schedules','scheduleRows'],['exceptions','exceptionRows']].forEach(([section,id])=>{
      if(!$(id))return;$(id).replaceChildren();
      config[section].forEach((row,i)=>{
        const p=document.createElement('p');p.append(text('strong',row.name||row.hostname||row.id));
        const detail=section==='schedules'?` · ${row.start}–${row.end} ${row.timezone} · days ${row.weekdays.map(day=>DAYS[day]).join(', ')}`:section==='hosts'?` · ${row.timezone} · groups ${(row.groups||[]).join(', ')} · log monitoring ${row.telemetry_enabled?'enabled':'off'}`:` · rule ${MS.label(row.rule_id)} · expires ${row.expires_at} · ${row.ticket}`;
        p.append(document.createTextNode(detail));button('Edit',()=>editObject(section,i),p,true);button('Delete from draft',()=>{config[section].splice(i,1);draft();},p,true);$(id).append(p);
      });
    });
  }
  const objectSchema={
    hosts:[['hostname','Host name (with or without its domain)'],['timezone','Time zone (for example Asia/Taipei)'],['groups','Groups (comma-separated)','list'],['roles','Roles (comma-separated)','list'],['telemetry_enabled','Warn if expected logs stop arriving','bool'],['max_silence_seconds','Warn after no logs for (seconds)','number'],['expected_sources','Expected Windows activity','list']],
    schedules:[['id','Reference (unique name)'],['name','Name'],['timezone','Time zone (for example Asia/Taipei)'],['hosts','Host names (separate with commas)','list'],['groups','Groups (comma-separated)','list'],['weekdays','Days of the week','ints'],['start','Start (HH:MM)','time'],['end','End time (activity at this time is outside the window)','time'],['dates','Additional approved dates YYYY-MM-DD','list'],['exclude_dates','Excluded dates / holidays YYYY-MM-DD','list'],['exception_only','Only for a scoped exception (does not approve other shells)','bool']],
    exceptions:[['id','Reference (unique name)'],['rule_id','Rule this exception applies to'],['hosts','Exact hostnames','list'],['groups','Groups','list'],['process_path','Full executable path'],['parent_path','Full parent path'],['command_glob','Approved command pattern (* matches any text; ? matches one character)'],['user','Exact user / service account'],['schedule_id','Approved hours'],['expires_at','Expires at (include time zone, for example 2026-12-31T23:59:00+08:00)'],['ticket','Approval / change ticket']]
  };
  function editObject(section,i,isNew=false){
    if(!MS.confirmDiscard(editorDirty))return;editorDirty=false;
    editingObject={section,i,isNew};const row=config[section][i],p=$('objectFields');p.replaceChildren();$('objectTitle').textContent={hosts:'Edit host settings',schedules:'Edit approved hours',exceptions:'Edit approved exception'}[section];
    objectSchema[section].forEach(([k,label,type])=>{
      if(k==='weekdays'){choices(p,k,label,row[k],DAYS.map((name,day)=>[day,name]));return;}
      if(k==='roles'){
        const roles=knownRoles();choices(p,k,label,row[k],roles.map(v=>[v,ROLE_HELP[v]||v]));
        const other=input(p,'roles_other','Other roles (comma-separated)',(row[k]||[]).filter(v=>!roles.includes(v)));other.placeholder='database, domain_controller';return;}
      if(k==='timezone'){
        const tz=input(p,k,label,row[k]),help=text('small','');help.className='field-help';tz.setAttribute('list','timeZoneList');tz.placeholder=LOCAL_TZ;
        tz.parentElement.append(help);tz.addEventListener('input',()=>zoneHint(tz,help));zoneHint(tz,help);return;}
      if(k==='expected_sources'){const options=[...new Set(['security_4688','sysmon_1','powershell_4104',...(row[k]||[])])];choices(p,k,label,row[k],options.map(source=>[source,MS.label(source)]));return;}
      let options=null;
      if(k==='id'){const ref=input(p,k,label,row[k],'hidden');ref.parentElement.hidden=true;return;}
      if(k==='rule_id')options=[{value:'',label:'Choose a rule'},...config.rules.filter(rule=>['out_of_hours_shell','nxlog_severity_event','high_severity_event'].includes(rule.id)||(rule.kind==='match'&&(rule.scope||'windows')==='windows')).map(rule=>({value:rule.id,label:rule.name}))];
      if(k==='schedule_id')options=[{value:'',label:'Choose approved hours'},...config.schedules.map(schedule=>({value:schedule.id,label:schedule.name||schedule.id}))];
      if(options&&row[k]&&!options.some(option=>option.value===row[k]))options.push({value:row[k],label:row[k]+' (not found — choose a replacement)'});
      input(p,k,label,row[k],type==='bool'?'checkbox':type==='number'?'number':type==='time'?'time':'text',options);
    });
    $('objectEditor').hidden=false;$('objectEditor').scrollIntoView({behavior:'smooth'});
  }
  function render(){renderRules();renderObjects();}
  async function loadFields(){
    fillLists();
    try{const d=await api('/api/detection/fields');extractedFields=new Set(d.fields.map(f=>f.name));fillLists(d.fields);}catch{/* the built-in list still works */}
  }
  async function load(){
    config=await api('/api/detection/config');dirty=false;const warning=config.load_warning;delete config.load_warning;savedConfig=JSON.parse(JSON.stringify(config));render();changeSummary();
    if(warning)status(warning,true);else status(`Settings saved${config.updated_by?' · '+config.updated_by+' · '+config.updated_at:''}`);
  }
  async function unprofiled(){
    const box=$('unprofiledRows');if(!box)return;const rows=await api('/api/detection/unprofiled-hosts');box.replaceChildren();
    if(!rows.length){box.append(text('p','Every Windows host recently sending process/script events has a profile.'));return;}
    box.append(text('p',`${rows.length} Windows host(s) sent process/script events without a profile. Their timezone, roles, schedules and exceptions do not apply until one is added:`));
    rows.forEach(h=>{const p=document.createElement('p');p.append(text('strong',h.hostname));p.append(document.createTextNode(` · last seen ${MS.fmtTime(h.last_seen)} (${MS.fmtAgo(h.last_seen)}) · ${(h.sources||[]).join(', ')}`));
      button('Add profile',()=>{config.hosts.push({hostname:h.hostname,timezone:LOCAL_TZ,groups:[],roles:[],telemetry_enabled:false,max_silence_seconds:3600,expected_sources:['security_4688']});draft();editObject('hosts',config.hosts.length-1,true);},p,true);box.append(p);});
  }
  async function telemetry(){
    const d=await api('/api/detection/telemetry');$('telemetryRows').replaceChildren();
    if(!Object.keys(d).length)$('telemetryRows').append(text('p','No log delivery checks yet. Enable monitoring for a host above, then check the log collection service in System Health.'));
    Object.entries(d).forEach(([key,v])=>$('telemetryRows').append(text('p',`${key.split('|').map(part=>MS.label(part)).join(' · ')}: ${MS.label(v.status)} · last receipt ${v.last_received_at?MS.fmtTime(v.last_received_at)+' ('+MS.fmtAgo(v.last_received_at)+')':'not yet received'} · checked ${MS.fmtTime(v.checked_at)}`)));
  }
  if($('saveDetection'))$('saveDetection').onclick=async()=>{if(editorDirty){status('Choose Apply to draft in the open editor before saving.',true);return;}$('saveDetection').disabled=true;try{config=await api('/api/detection/config',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(config)});dirty=false;savedConfig=JSON.parse(JSON.stringify(config));render();changeSummary();status(`Changes saved. Detection updates within five seconds.`);}catch(e){status(e.message,true);}finally{$('saveDetection').disabled=!editable;}};
  if($('reloadDetection'))$('reloadDetection').onclick=()=>{if(!MS.confirmDiscard(dirty||editorDirty))return;editorDirty=false;load().catch(e=>status(e.message,true));};
  if($('newRule')){
    $('newRule').disabled=!editable;$('newRule').onclick=()=>{if(!MS.confirmDiscard(editorDirty))return;editorDirty=false;config.rules.push({id:'custom_'+Date.now(),name:'New detection rule',kind:'match',scope:'windows',enabled:true,severity:'warning',conditions:[{field:'process.name',op:'equals',value:'cmd.exe'}]});draft();editRule(config.rules.length-1,true);};
    $('addCondition').onclick=()=>{condition();editorDirty=true;};$('cancelRule').onclick=()=>{if(!MS.confirmDiscard(editorDirty))return;editorDirty=false;if(editingRule.isNew){config.rules.splice(editingRule.i,1);draft();}$('ruleEditor').hidden=true;};
    $('ruleForm').onsubmit=e=>{
      e.preventDefault();
      const r=config.rules[editingRule.i],f=e.target;
      let rawPredicate=$('advancedPredicate').value.trim();
      let rawExecution=$('ruleExecutionJSON').value.trim();
      if(r.kind==='match'){
        const builtExec=collectMdExecution();
        if(builtExec===false)return;
        if(builtExec!==null){rawExecution=builtExec;$('ruleExecutionJSON').value=builtExec;}
        const builtPred=collectMdPredicate();
        if(builtPred===false)return;
        if(builtPred!==null){rawPredicate=builtPred;$('advancedPredicate').value=builtPred;}
      }
      let predicate;
      let exclusions;
      let execution;
      if(r.kind==='match' && rawExecution){
        try { execution=JSON.parse(rawExecution); }
        catch { MS.toast('Enter valid execution JSON.', 'error');return; }
        if(!execution||Array.isArray(execution)||typeof execution!=='object'){
          MS.toast('Execution settings must be a JSON object.', 'error');return;
        }
      }
      if(r.kind==='match' && rawPredicate){
        try { predicate=JSON.parse(rawPredicate); }
        catch { MS.toast('Enter valid condition JSON.', 'error');return; }
      }
      if(r.kind==='match' && $('ruleExclusionsJSON').value.trim()){
        try { exclusions=JSON.parse($('ruleExclusionsJSON').value); }
        catch { MS.toast('Enter a JSON array of rule exclusions.', 'error');return; }
        if(!Array.isArray(exclusions)){MS.toast('Enter a JSON array of rule exclusions.', 'error');return;}
      }
      if(r.kind!=='builtin'){
        const rawWindow=value(f,'correlationWindow'), windowSeconds=Number(rawWindow);
        const allowMissingSession=f.elements.namedItem('correlationAllowMissingSession').checked;
        const includeSource=f.elements.namedItem('correlationIncludeSource').checked;
        const fields=Object.fromEntries(['actor','target','session','operation'].map(role=>[role,value(f,'correlation_'+role).trim()]));
        if(allowMissingSession && !fields.session)delete fields.session;
        const fieldVals=Object.values(fields);
        const missingRequired=fieldVals.some(key=>!key)||(allowMissingSession?['actor','target','operation'].some(role=>!fields[role]):fieldVals.length!==4);
        if(rawWindow && (!Number.isInteger(windowSeconds)||windowSeconds<1||windowSeconds>300||
            missingRequired||new Set(fieldVals).size!==fieldVals.length)){
          MS.toast(allowMissingSession?'Provide 1–300 seconds and distinct actor, target, and operation fields (session optional).':'Provide 1–300 seconds and four distinct identity fields.', 'error');return;
        }
        if(rawWindow){
          r.correlation={window_seconds:windowSeconds,fields};
          if(f.elements.namedItem('correlationNewOnly').checked)r.correlation.new_only=true;
          if(allowMissingSession)r.correlation.allow_missing_session=true;
          if(includeSource)r.correlation.include_source=true;
        }else delete r.correlation;
      }
      r.name=value(f,'name');r.severity=value(f,'severity');
      ['threshold','window_seconds'].forEach(k=>{if(k in r)r[k]=Number(value(f,k));});
      ['children','parents','scoped_parents','excluded_children'].forEach(k=>{if(k in r)r[k]=csv(value(f,k));});
      if(r.kind==='web_shell')r.child_match=value(f,'child_match');
      if('required_role'in r)r.required_role=value(f,'required_role');
      if(r.kind==='match'){
        r.scope=value(f,'scope');
        if(execution)r.execution=execution;else delete r.execution;
        if(exclusions)r.rule_exclusions=exclusions;else delete r.rule_exclusions;
        if(rawPredicate){
          r.predicate=predicate;
          delete r.conditions;
        }else{
          delete r.predicate;
          r.conditions=[...$('conditionRows').children].map(row=>Object.fromEntries([...row.querySelectorAll('[data-key]')].map(el=>[el.dataset.key,el.value])));
        }
      }
      $('ruleEditor').hidden=true;editorDirty=false;draft();
    };
    $('simulationEvent').value=JSON.stringify({EventID:4688,Channel:'Security',SourceName:'Microsoft-Windows-Security-Auditing',Hostname:'HMSWEB1',EventTime:'2026-10-15T22:56:35+08:00',NewProcessName:'C:\\Windows\\System32\\cmd.exe',ParentProcessName:'C:\\Tomcat\\tomcat7.exe',NewProcessId:'0x2bc',ProcessId:'0xe74',CommandLine:'cmd.exe /c whoami',SubjectUserName:'SYSTEM'},null,2);
    $('simulateRule').onclick=async()=>{if(editorDirty){$('simulationSummary').textContent='Apply the open editor to the draft first. No test was sent; these edits have not been included.';return;}try{const d=await api('/api/detection/simulate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify((()=>{const t=$('simulationEvent').value;let parsed=null;try{parsed=JSON.parse(t);}catch{}return parsed&&typeof parsed==='object'&&!Array.isArray(parsed)?{event:parsed,config}:{raw:t,config};})())});const summary=$('simulationSummary');summary.replaceChildren();
      summary.append(text('p',dirty?'Tested the current unsaved draft. Save changes to activate it.':'Tested the saved version.'));
      summary.append(text('strong',d.findings.length?`${d.findings.length} rule condition(s) matched`:'No rule conditions matched this sample'));
      d.findings.forEach(finding=>summary.append(text('p',MS.label(finding.rule_id)+' · '+MS.alertSeverity(finding.severity))));
      if(d.time_status&&d.time_status!=='valid')summary.append(text('p','Time-based rules could not be checked. Include a time zone in the event or set the host time zone.'));
      summary.append(text('p','Preview only. Threshold, sequence and absence need a live observation window.'));
      $('simulationResult').textContent=JSON.stringify(d,null,2);}catch(e){$('simulationSummary').textContent='The sample could not be tested. Check the event and rule settings below.';$('simulationResult').textContent=e.message;}};
  }
  if($('testDraftTop'))$('testDraftTop').onclick=()=>{$('simulationEvent').scrollIntoView({block:'center'});$('simulateRule').click();};
  if($('newHost')){
    const add=(section,row)=>{if(!MS.confirmDiscard(editorDirty))return;editorDirty=false;config[section].push(row);draft();editObject(section,config[section].length-1,true);};
    ['newHost','newSchedule','newException'].forEach(id=>$(id).disabled=!editable);
    $('newHost').onclick=()=>add('hosts',{hostname:'NEW-HOST',timezone:LOCAL_TZ,groups:[],roles:[],telemetry_enabled:false,max_silence_seconds:3600,expected_sources:['security_4688']});
    $('newSchedule').onclick=()=>add('schedules',{id:'window_'+Date.now(),name:'Business hours',timezone:LOCAL_TZ,hosts:[],groups:[],weekdays:[0,1,2,3,4],start:'09:00',end:'18:00',dates:[],exclude_dates:[]});
    $('newException').onclick=()=>add('exceptions',{id:'exception_'+Date.now(),rule_id:'out_of_hours_shell',hosts:[],groups:[],process_path:'',parent_path:'',command_glob:'',user:'',schedule_id:'',expires_at:'',approved_by:'recorded on save',ticket:''});
    $('cancelObject').onclick=()=>{if(!MS.confirmDiscard(editorDirty))return;editorDirty=false;if(editingObject.isNew){config[editingObject.section].splice(editingObject.i,1);draft();}$('objectEditor').hidden=true;};
    $('objectForm').onsubmit=e=>{e.preventDefault();const {section,i}=editingObject,row=config[section][i];objectSchema[section].forEach(([k,label,type])=>{row[k]=objectValue(e.target,k,type);});$('objectEditor').hidden=true;editorDirty=false;draft();};
    $('refreshTelemetry').onclick=()=>Promise.all([telemetry(),unprofiled()]).catch(e=>status(e.message,true));
  }
  // Leaving the page (sidebar link, close, reload) must not silently drop a draft.
  window.addEventListener('beforeunload',e=>{if(dirty){e.preventDefault();e.returnValue='';}});
  // "Why didn't this fire?": replay repeated-activity rules over stored events.
  async function nearMisses(){
    const box=$('nearMissRows');if(!box)return;
    const minutes=$('nearMissWindow').value;box.replaceChildren(text('p','Checking recent events…'));
    const d=await api('/api/detection/near-misses?minutes='+encodeURIComponent(minutes));box.replaceChildren();
    const table=document.createElement('table'),head=document.createElement('tr');
    ['Rule','Alerts when','Result','Closest sources'].forEach(h=>head.append(text('th',h)));
    const thead=document.createElement('thead');thead.append(head);table.append(thead);const body=document.createElement('tbody');
    d.rules.forEach(r=>{
      const tr=document.createElement('tr');
      tr.append(text('td',MS.label(r.id)),text('td',`${r.threshold} matching events within ${r.window_seconds}s from one source`));
      const peak=r.top.length?Math.max(...r.top.map(k=>k.peak)):0;
      const result=!r.enabled&&r.fires?`Turned off — would have alerted ${r.fires}×`:r.fires?`Alerted ${r.fires}×`:!r.sources?'No matching events':`Not triggered — closest was ${peak} of ${r.threshold}`;
      const cell=text('td',result);if(!r.enabled&&r.fires||(!r.fires&&peak>=Math.max(1,r.threshold-1)))cell.className='detect-error';tr.append(cell);
      tr.append(text('td',r.top.slice(0,3).map(k=>`${k.key}: peak ${k.peak} of ${r.threshold}${k.fires?` (alerted ${k.fires}×)`:''}, last ${MS.fmtTime(k.last_at)}`).join('\n')||'—'));
      body.append(tr);
    });
    table.append(body);box.append(table);
    box.append(text('p',`Replayed ${d.scanned} stored event${d.scanned===1?'':'s'} from the last ${d.window_minutes} min${d.truncated?' (newest events only — narrow the window to cover all)':''} with the saved thresholds. Live counts reset when the collection service restarts, so a replayed alert can differ from what was raised.`));
  }
  if($('nearMissRefresh')){$('nearMissRefresh').onclick=()=>nearMisses().catch(e=>status(e.message,true));$('nearMissWindow').onchange=()=>nearMisses().catch(e=>status(e.message,true));}
  loadFields();
  load().then(async()=>{
    const q=new URLSearchParams(location.search);
    if(q.get('sample_alert')&&$('simulationEvent')){const ctx=await api('/api/alerts/'+encodeURIComponent(q.get('sample_alert'))+'/context');if(ctx.sample)$('simulationEvent').value=ctx.sample;else $('simulationSummary').textContent='Sample preview unavailable. Open the original evidence and paste a sample.';const i=config.rules.findIndex(r=>r.id===ctx.rule_id);if(i>=0)editRule(i);status('Alert #'+ctx.alert_id+' sample loaded. Testing does not save events or settings.');}
    if($('telemetryRows'))return Promise.all([telemetry(),unprofiled()]);if($('nearMissRows'))return nearMisses();
  }).catch(e=>status(e.message,true));

  // --- Feature A: Managed Detection visual rule & predicate builders (EH-SIEM style) ---
  const MD_OPS=[
    ['eq','is'],
    ['ne','is not'],
    ['in','is one of (comma-separated)'],
    ['contains','contains'],
    ['starts_with','starts with'],
    ['gt','>'],
    ['gte','≥'],
    ['lt','<'],
    ['lte','≤'],
    ['exists','exists (true/false)']
  ];
  let mdPredEditable=false, mdPredDirty=false, mdExecDirty=false;
  function mdSelectedMode(){
    const el=document.querySelector('input[name="mdExecMode"]:checked');
    return el?el.value:'single';
  }
  function syncMdModeVisibility(){
    const mode=mdSelectedMode();
    if($('mdThresholdFields'))$('mdThresholdFields').hidden=mode!=='threshold';
    if($('mdAbsenceFields'))$('mdAbsenceFields').hidden=mode!=='absence';
    if(mode==='sequence'&&$('executionRule'))$('executionRule').open=true;
  }
  function renderMdPredRows(items=[]){
    const host=$('mdPredRows');if(!host)return;
    host.replaceChildren();
    for(let i=0;i<6;i++){
      const item=items[i]||{field:'',op:'eq',value:''};
      const row=document.createElement('div');
      row.style.cssText='display:grid;grid-template-columns:1.2fr 1fr 1.4fr;gap:6px;align-items:center;';
      row.dataset.mdRow='1';
      const field=document.createElement('input');
      field.type='text';field.dataset.key='field';field.placeholder='Field (e.g. source.ip)';
      field.setAttribute('list','conditionFieldList');field.value=item.field||'';field.disabled=!editable;
      const op=document.createElement('select');
      op.dataset.key='op';op.disabled=!editable;
      MD_OPS.forEach(([v,lbl])=>{const o=text('option',lbl);o.value=v;op.append(o);});
      op.value=MD_OPS.some(([v])=>v===item.op)?item.op:'eq';
      const val=document.createElement('input');
      val.type='text';val.dataset.key='value';val.placeholder='Value';val.disabled=!editable;
      val.value=Array.isArray(item.value)?item.value.join(', '):(item.value===undefined||item.value===null?'':String(item.value));
      [field,op,val].forEach(el=>el.addEventListener('input',()=>{mdPredDirty=true;editorDirty=true;changeSummary();}));
      op.addEventListener('change',()=>{mdPredDirty=true;editorDirty=true;changeSummary();});
      row.append(field,op,val);
      host.append(row);
    }
  }
  function initMdBuilders(r){
    const isMatch=r.kind==='match';
    mdPredEditable=false;mdPredDirty=false;mdExecDirty=false;
    if($('mdModePanel'))$('mdModePanel').hidden=!isMatch;
    if($('mdPredicateBuilder'))$('mdPredicateBuilder').hidden=!isMatch;
    if(!isMatch)return;
    const exec=r.execution&&typeof r.execution==='object'?r.execution:null;
    const mode=exec&&['threshold','absence','sequence'].includes(exec.mode)?exec.mode:'single';
    document.querySelectorAll('input[name="mdExecMode"]').forEach(el=>{
      el.checked=el.value===mode;
      el.disabled=!editable;
      el.onchange=()=>{mdExecDirty=true;editorDirty=true;syncMdModeVisibility();changeSummary();};
    });
    if($('mdThresholdCount'))$('mdThresholdCount').value=exec?.count ?? 5;
    if($('mdThresholdSeconds'))$('mdThresholdSeconds').value=exec?.seconds ?? 300;
    if($('mdThresholdGroup'))$('mdThresholdGroup').value=Array.isArray(exec?.group_fields)?exec.group_fields.join(', '):'';
    if($('mdAbsenceSeconds'))$('mdAbsenceSeconds').value=exec?.seconds ?? 600;
    if($('mdAbsenceTargets'))$('mdAbsenceTargets').value=Array.isArray(exec?.targets)
      ? exec.targets.map(t=>typeof t==='string'?t:[t.source,t.host].filter(Boolean).join(' | ')).join('\n')
      : '';
    ['mdThresholdCount','mdThresholdSeconds','mdThresholdGroup','mdAbsenceSeconds','mdAbsenceTargets'].forEach(id=>{
      const el=$(id);if(!el)return;
      el.disabled=!editable;
      el.oninput=()=>{mdExecDirty=true;editorDirty=true;changeSummary();};
    });
    if($('ruleExecutionJSON'))$('ruleExecutionJSON').oninput=()=>{mdExecDirty=false;};
    syncMdModeVisibility();
    // Visual predicate builder supports empty or flat all/any (up to 6 leaves).
    const pred=r.predicate;
    let flat=null, combine='all';
    if(!pred){flat=[];}
    else if(pred && typeof pred==='object' && Array.isArray(pred.all) && Object.keys(pred).length===1 && pred.all.length<=6 && pred.all.every(c=>c&&typeof c==='object'&&'field'in c&&'op'in c)){
      flat=pred.all;combine='all';
    }else if(pred && typeof pred==='object' && Array.isArray(pred.any) && Object.keys(pred).length===1 && pred.any.length<=6 && pred.any.every(c=>c&&typeof c==='object'&&'field'in c&&'op'in c)){
      flat=pred.any;combine='any';
    }else if(pred && typeof pred==='object' && 'field'in pred && 'op'in pred && Object.keys(pred).length===3){
      flat=[pred];combine='all';
    }
    if(flat!==null){
      mdPredEditable=true;
      $('mdPredicateBuilder').hidden=false;
      if($('mdPredCombine')){$('mdPredCombine').value=combine;$('mdPredCombine').disabled=!editable;$('mdPredCombine').onchange=()=>{mdPredDirty=true;editorDirty=true;changeSummary();};}
      renderMdPredRows(flat);
    }else{
      mdPredEditable=false;
      $('mdPredicateBuilder').hidden=true;
      $('advancedRule').open=true;
    }
    if($('advancedPredicate'))$('advancedPredicate').oninput=()=>{mdPredDirty=false;};
  }
  function collectMdExecution(){
    if(!mdExecDirty)return null;
    const mode=mdSelectedMode();
    if(mode==='sequence')return null;
    if(mode==='single')return '';
    if(mode==='threshold'){
      const count=Number($('mdThresholdCount').value);
      const seconds=Number($('mdThresholdSeconds').value);
      const group_fields=csv($('mdThresholdGroup').value);
      if(!Number.isInteger(count)||count<2||count>1000){MS.toast('Threshold count must be 2–1000.','error');return false;}
      if(!Number.isInteger(seconds)||seconds<1||seconds>86400){MS.toast('Threshold seconds must be 1–86400.','error');return false;}
      if(!group_fields.length){MS.toast('Provide at least one group-by field for threshold mode.','error');return false;}
      return JSON.stringify({mode:'threshold',count,seconds,group_fields},null,2);
    }
    if(mode==='absence'){
      const seconds=Number($('mdAbsenceSeconds').value);
      if(!Number.isInteger(seconds)||seconds<1||seconds>86400){MS.toast('Absence timeout must be 1–86400 seconds.','error');return false;}
      const lines=($('mdAbsenceTargets').value||'').split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
      const targets=lines.map(line=>{
        const parts=line.split('|').map(s=>s.trim()).filter(Boolean);
        return parts.length>=2?{source:parts[0],host:parts[1]}:{source:parts[0]};
      });
      if(!targets.length){MS.toast('Provide at least one expected target for absence mode.','error');return false;}
      return JSON.stringify({mode:'absence',seconds,targets},null,2);
    }
    return null;
  }
  function coerceMdVal(op,raw){
    if(op==='exists'){
      const low=raw.trim().toLowerCase();
      if(low==='true'||low==='1'||low==='yes')return true;
      if(low==='false'||low==='0'||low==='no')return false;
      throw new Error('exists value must be true or false');
    }
    if(op==='in'){
      const arr=csv(raw);
      if(!arr.length)throw new Error('in operator needs at least one comma-separated value');
      return arr;
    }
    if(['gt','gte','lt','lte'].includes(op)){
      const n=Number(raw);
      if(raw.trim()===''||!Number.isFinite(n))throw new Error(op+' requires a numeric value');
      return n;
    }
    return raw;
  }
  function collectMdPredicate(){
    if(!mdPredEditable||!mdPredDirty)return null;
    const rows=[...$('mdPredRows').querySelectorAll('[data-md-row="1"]')];
    const items=[];
    try{
      for(const row of rows){
        const field=row.querySelector('[data-key="field"]').value.trim();
        const op=row.querySelector('[data-key="op"]').value;
        const raw=row.querySelector('[data-key="value"]').value.trim();
        if(!field&&!raw)continue;
        if(!field){throw new Error('Condition row has a value but no field name.');}
        items.push({field,op,value:coerceMdVal(op,raw)});
      }
    }catch(err){MS.toast(err.message,'error');return false;}
    if(!items.length)return '';
    const combine=$('mdPredCombine').value==='any'?'any':'all';
    return JSON.stringify({[combine]:items},null,2);
  }
})();
