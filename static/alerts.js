/* Alert queue: one place to triage every alert (filters, detail drawer,
   workflow, evidence, keyboard). Same hold-and-pill refresh as the dashboard. */
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const canTriage = $('alertQueue').dataset.canTriage === 'yes';
  // Mirrors alert_workflow.TRANSITIONS so the UI only offers moves the server accepts.
  const NEXT = {new: ['acknowledged', 'investigating', 'resolved'], acknowledged: ['investigating', 'resolved'],
                investigating: ['resolved'], resolved: ['closed', 'investigating'], closed: ['investigating']};
  const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  const status = a => (a.workflow_status || 'new').toLowerCase();
  let rows = [], selected = -1, openId = null, maxId = 0;
  let drawerDirty=false,saving=false,listSequence=0,historyBusy=false,historyLoaded=false;
  MS.guardDraft(()=>drawerDirty);
  const picked = new Set();   // bulk selection, by alert id

  async function api(url, options) {
    const r = await fetch(url, options);
    let d = null;
    try { d = await r.json(); } catch (e) { /* non-JSON */ }
    if (!r.ok) throw new Error((d && d.error) || `Request failed (${r.status})`);
    return d;
  }

  // ---- filters <-> URL -----------------------------------------------------
  const FILTERS = [['status', 'fStatus'], ['severity', 'fSeverity'], ['rule', 'fRule'], ['assignee', 'fAssignee'], ['q', 'fQuery']];
  function params() {
    const p = new URLSearchParams({limit: '500'});
    FILTERS.forEach(([k, id]) => { if ($(id).value.trim()) p.set(k, $(id).value.trim()); });
    return p;
  }
  function syncUrl() {
    const u = new URLSearchParams();
    FILTERS.forEach(([k, id]) => { const v = $(id).value.trim(); if (k === 'status' ? v !== 'open' : v) u.set(k, k === 'status' && !v ? 'all' : v); });
    if (openId) u.set('id', openId);
    history.replaceState({}, '', location.pathname + (u.toString() ? '?' + u : ''));
  }
  function restore() {
    const u = new URLSearchParams(location.search);
    FILTERS.forEach(([k, id]) => {
      if (!u.has(k)) return;
      const v = u.get(k) === 'all' && k === 'status' ? '' : u.get(k);
      if (k === 'rule' && v && ![...$(id).options].some(o => o.value === v)) $(id).add(new Option(MS.label(v), v));
      $(id).value = v;
    });
    return u.get('id');
  }

  // ---- list ---------------------------------------------------------------
  // New alerts land at the top; don't shift rows under the pointer or a
  // scrolled list. The drawer is never redrawn by a refresh.
  let pointerInList = false;
  function held() {
    const sc = $('aqRows').closest('.table-scroll');
    return !!document.querySelector('dialog[open]') || pointerInList || (sc && sc.scrollTop > 8);
  }
  function occurrences(a) { return (a.detection_evidence && a.detection_evidence.occurrences) || 1; }
  function host(a) { return (a.detection_evidence && a.detection_evidence.fields && a.detection_evidence.fields['host.name']) || a.source_ip || '—'; }

  async function load(opts) {
    const background = !!(opts && opts.background),append=!!(opts&&opts.append);
    if(historyBusy&&(background||append))return;
    const p=params();if(append&&rows.length)p.set('before_id',Math.min(...rows.map(a=>a.id)));
    if(append)historyBusy=true;const sequence=++listSequence;
    // Background polls must not keep an idle session alive.
    let data;
    try{data=await MS.read('Alert queue','/api/alerts?'+p,background?{headers:{'X-Background-Poll':'1'}}:undefined,()=>load());}
    catch(e){if(append)historyBusy=false;throw e;}
    if(sequence!==listSequence){if(append)historyBusy=false;return;}
    if(append)historyBusy=false;
    if (background && (held()||historyLoaded)) {
      const fresh = data.filter(a => a.id > maxId).length;
      $('aqNewPill').textContent = fresh ? `${fresh} new ↑` : '';
      $('aqNewPill').classList.toggle('show', fresh > 0);
      return;
    }
    $('aqNewPill').classList.remove('show');
    const keep = rows[selected] && rows[selected].id;
    rows=append?[...rows,...data.filter(row=>!rows.some(old=>old.id===row.id))]:data;
    if(append)historyLoaded=true;else if(!background)historyLoaded=false;
    $('aqOlder').hidden=data.length<500;
    // Bulk actions only ever target alerts that are still shown.
    const shown = new Set(rows.map(a => a.id));
    [...picked].forEach(id => { if (!shown.has(id)) picked.delete(id); });
    maxId = Math.max(maxId, 0, ...rows.map(a => a.id));
    selected = keep ? rows.findIndex(a => a.id === keep) : (rows.length ? 0 : -1);
    render();
    if (!background) syncUrl();
  }
  function render() {
    const body = $('aqRows');
    $('aqCount').textContent = `${rows.length}${rows.length >= 500 ? '+' : ''} alert${rows.length === 1 ? '' : 's'}`;
    if (!rows.length) {
      updateBulk();
      body.innerHTML = `<tr><td colspan="9" class="muted">No alerts match these filters.${$('fStatus').value === 'open' ? ' There are no open alerts in this view.' : ''}</td></tr>`;
      return;
    }
    body.innerHTML = rows.map((a, i) => `
      <tr data-i="${i}" class="${i === selected ? 'sel' : ''}" aria-selected="${i === selected}">
        ${canTriage ? `<td class="c-sel"><input type="checkbox" class="aq-pick" data-id="${a.id}"${picked.has(a.id) ? ' checked' : ''} aria-label="Select alert #${a.id}"></td>` : ''}
        <td class="msg-cell t">${MS.timeHTML(a.created_at, true)}</td>
        <td><span class="badge sev-${esc(a.severity)}">${esc(MS.alertSeverity(a.severity))}</span></td>
        <td>${esc(MS.label(a.rule_name))}</td>
        <td class="msg-cell">${esc(host(a))}${(a.entity_labels || []).map(MS.entityTag).join('')}</td>
        <td class="desc c-desc"><div class="line">${esc(a.description)}</div></td>
        <td><span class="st st-${esc(status(a))}">${esc(MS.label(status(a)))}</span></td>
        <td>${esc(a.workflow_assignee) || '<span class="muted">—</span>'}</td>
        <td class="c-count">${occurrences(a)}</td>
      </tr>`).join('');
    body.querySelectorAll('tr[data-i]').forEach(tr => tr.addEventListener('click', () => { select(+tr.dataset.i); open(rows[+tr.dataset.i].id); }));
    body.querySelectorAll('.aq-pick').forEach(cb => cb.addEventListener('click', e => {
      e.stopPropagation();
      const id = +cb.dataset.id;
      cb.checked ? picked.add(id) : picked.delete(id);
      updateBulk();
    }));
    updateBulk();
  }
  function updateBulk() {
    if (!canTriage) return;
    $('aqBulk').hidden = picked.size === 0;
    $('aqBulkCount').textContent = `${picked.size} selected`;
    const all = $('aqSelectAll');
    if (all) { all.checked = rows.length > 0 && picked.size === rows.length; all.indeterminate = picked.size > 0 && picked.size < rows.length; }
  }
  function togglePick(i) {
    const a = rows[i]; if (!a || !canTriage) return;
    picked.has(a.id) ? picked.delete(a.id) : picked.add(a.id);
    const cb = $('aqRows').querySelector(`.aq-pick[data-id="${a.id}"]`); if (cb) cb.checked = picked.has(a.id);
    updateBulk();
  }
  async function bulk(payload, verb) {
    const ids = [...picked];
    if (!ids.length) return;
    if(saving||!MS.confirmDiscard(drawerDirty))return;
    try {
      const d = await api('/api/alerts/workflow/bulk', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ids, ...payload})});
      drawerDirty=false;
      const parts = [`${d.updated.length} ${verb}`];
      if (d.unchanged.length) parts.push(`${d.unchanged.length} already set`);
      if (d.skipped.length) parts.push(`${d.skipped.length} skipped (${d.skipped[0].reason}${d.skipped.length > 1 ? ', …' : ''})`);
      MS.toast(parts.join(' · '), d.skipped.length ? 'info' : 'success');
      picked.clear();
      await load();
      if (openId) open(openId);
    } catch (err) { MS.toast(err.message, 'error'); }
  }
  function select(i) {
    if (!rows.length) return;
    selected = Math.max(0, Math.min(rows.length - 1, i));
    $('aqRows').querySelectorAll('tr[data-i]').forEach(tr => {
      const on = +tr.dataset.i === selected;
      tr.classList.toggle('sel', on); tr.setAttribute('aria-selected', on);
      if (on) tr.scrollIntoView({block: 'nearest'});
    });
  }

  // ---- drawer -------------------------------------------------------------
  const PINNED = ['host.name', 'user.name', 'process.parent.name', 'process.name', 'process.command_line',
                  'process.path', 'process.parent.path', 'script.text', 'source.ip', 'message'];
  async function open(id) {
    if(saving||!MS.confirmDiscard(drawerDirty))return;drawerDirty=false;
    openId = id; syncUrl();
    const drawer = $('aqDrawer');
    drawer.hidden = false; $('aqWrap').classList.add('drawer-open');
    drawer.innerHTML = '<p class="muted">Loading alert…</p>';
    try {
      const [wf, ev, context] = await Promise.all([api(`/api/alerts/${id}/workflow`), api(`/api/detection/alerts/${id}/evidence`),api(`/api/alerts/${id}/context`).catch(()=>null)]);
      if (openId !== id) return;
      const a = {...wf.alert, ...(ev.alert || {})};
      const st = status(a);
      const evidence = a.detection_evidence || {};
      const revision = evidence.evidence_revision;
      const needsReview = revision && evidence.reviewed_revision !== revision;
      const fields = evidence.fields || {};
      const keyFields = PINNED.filter(k => fields[k]).map(k => `<dt title="${esc(k)}">${esc(MS.label(k))}</dt><dd>${esc(String(fields[k]).slice(0, 600))}</dd>`).join('');
      const history = (wf.events || []).map(e => `<div>${MS.timeHTML(e.at)} · <strong>${esc(e.actor)}</strong> ${esc(MS.label(e.from_status))} → ${esc(MS.label(e.to_status))}${e.assignee ? ' · assignee ' + esc(e.assignee) : ''}${e.outcome ? ' · outcome ' + esc(MS.label(e.outcome)) : ''}${e.note ? `<br><span class="muted">${esc(e.note)}</span>` : ''}</div>`).join('')
        || '<div class="muted">No status or assignment changes yet.</div>';
      const options = [st, ...(NEXT[st] || [])].map(s => `<option value="${s}"${s === st ? ' selected' : ''}>${s === st ? MS.label(s) + ' (current)' : MS.label(s)}</option>`).join('');
      const events = (ev.events || []).map(e => `#${e.id} · received ${MS.fmtTime(e.received_at)}\n${e.raw}`).join('\n\n');
      let contextLinks='';
      if(context?.window){
        const back=location.pathname+location.search;
        contextLinks='<div class="aq-context-links">'+(context.entities||[]).map(entity=>`<a class="aq-context" href="/correlate?${esc(new URLSearchParams({entity:entity.value,entity_type:entity.kind,...context.window,alert:id,return:back}).toString())}">Investigate ${esc(entity.kind)}: ${esc(entity.value)}</a>${MS.entityTag(entity.label)}`).join('')
          +`<a class="aq-context" href="/detection-rules?${esc(new URLSearchParams({sample_alert:id,rule:context.rule_id,return:back}).toString())}">Test the rule with this event</a></div>`;
      }
      const position=rows.findIndex(row=>row.id===id);
      drawer.innerHTML = `
        <h2><span>Alert #${a.id}</span><button type="button" id="aqClose" aria-label="Close detail">Close</button></h2>
        <p class="muted">${position>=0?`Alert ${position+1} of ${rows.length} loaded`:'This alert is outside the current filters'} · <a href="/alerts/${a.id}">Open investigation page →</a>${fields['process.name'] ? ` · <a href="/alerts/${a.id}#awTreePanel">View process tree →</a>` : ''}</p>${contextLinks}
        <div><span class="badge sev-${esc(a.severity)}">${esc(MS.alertSeverity(a.severity))}</span> <strong>${esc(MS.label(a.rule_name))}</strong></div>
        <p style="font-size:13px;line-height:1.5;">${esc(a.description)}</p>
        <dl><dt>Created</dt><dd>${MS.timeHTML(a.created_at, true)}</dd><dt>Source</dt><dd>${esc(a.source_ip || '—')}</dd>
            <dt>Occurrences</dt><dd>${occurrences(a)}</dd>${a.workflow_outcome ? `<dt>Outcome</dt><dd>${esc(MS.label(a.workflow_outcome))}</dd>` : ''}${keyFields}</dl>
        ${revision ? `<p>Evidence revision ${revision} · ${needsReview ? 'New evidence requires review' : 'Reviewed'}</p>` : ''}
        ${evidence.matched_fields?.length ? `<p>IOC matched fields: ${esc(evidence.matched_fields.join(', '))}</p>` : ''}
        ${canTriage ? `<form class="aq-form" id="aqForm">
          ${needsReview ? '<label><input type="checkbox" name="reviewEvidence"> I reviewed the evidence shown</label>' : ''}
          <label>Status<select name="status">${options}</select></label>
          <label id="aqOutcomeRow"${['resolved', 'closed'].includes(st) ? '' : ' hidden'}>Outcome<select name="outcome">${
            [{value: '', label: 'Choose an outcome…'}, ...MS.OUTCOMES.map(o => ({value: o, label: MS.label(o)}))]
              .map(o => `<option value="${o.value}"${o.value === (a.workflow_outcome || '') ? ' selected' : ''}>${esc(o.label)}</option>`).join('')
          }</select></label>
          <label>Assignee<input name="assignee" value="${esc(a.workflow_assignee || '')}" placeholder="unassigned"></label>
          <label>Note<textarea name="note" rows="2" placeholder="What you found / why"></textarea></label>
          <div><button type="submit" class="btn-primary">Save</button><button type="submit" name="next" value="1">Save and next</button>
            ${String(a.log_ids || '').trim() ? `<a href="/?ids=${esc(String(a.log_ids).trim())}" style="margin-left:10px;font-size:12px;">Open related logs →</a>` : ''}</div>
        </form>` : `<p class="muted">Read-only: analyst or administrator role is needed to change alerts.${String(a.log_ids || '').trim() ? ` <a href="/?ids=${esc(String(a.log_ids).trim())}">Open related logs →</a>` : ''}</p>`}
        <h3 style="font-size:13px;margin:14px 0 4px;">History</h3><div class="aq-hist">${history}</div>
        <h3 style="font-size:13px;margin:14px 0 4px;">Original events</h3>
        ${events ? `<pre>${esc(events)}</pre>` : '<p class="muted">No linked events are currently available here. Check Log Search for archived evidence.</p>'}
        <p class="muted" style="font-size:11px;">${esc(ev.note || '')}</p>`;
      $('aqClose').onclick = close;
      drawer.querySelectorAll?.('a').forEach(a=>a.addEventListener('click',()=>{
        const list=$('aqRows').closest('.table-scroll');
        try{sessionStorage.setItem('mini-siem-alert-position',JSON.stringify({query:location.search,id,loaded:rows.length,scroll:list?.scrollTop||0}));}catch{}
        if(a.getAttribute('href')?.startsWith('/?ids=')){const url=new URL(a.href,location.origin);url.searchParams.set('return',location.pathname+location.search);a.href=url.pathname+url.search;}
      }));
      if($('aqForm'))['input','change'].forEach(event=>$('aqForm').addEventListener(event,()=>{drawerDirty=true;}));
      if($('aqForm')){
        // Outcome is asked for when the alert is or becomes resolved/closed;
        // it is required when entering resolved (alert_workflow.next_outcome).
        const f=$('aqForm'),syncOutcome=()=>{const done=['resolved','closed'].includes(f.status.value);
          $('aqOutcomeRow').hidden=!done;f.outcome.required=f.status.value==='resolved'&&!['resolved','closed'].includes(st);};
        f.status.addEventListener('change',syncOutcome);syncOutcome();
      }
      if ($('aqForm')) $('aqForm').onsubmit = async e => {
        e.preventDefault();
        const f = e.target, body = {status: f.status.value, assignee: f.assignee.value.trim(), note: f.note.value.trim()};
        if (['resolved', 'closed'].includes(body.status) && f.outcome.value) body.outcome = f.outcome.value;
        if (revision) {
          body.evidence_revision = revision;
          body.review_evidence = !!f.reviewEvidence?.checked;
        }
        const advance=e.submitter?.name==='next',nextIds=rows.slice(Math.max(0,rows.findIndex(a=>a.id===id)+1)).map(a=>a.id);
        if(saving)return;saving=true;f.querySelectorAll('input,select,textarea,button').forEach(el=>el.disabled=true);
        try {
          await save(id, body);drawerDirty=false;
          MS.toast(`Alert #${id} saved (${MS.label(body.status)}).`, 'success');
          await load();saving=false;
          if(advance){
            const next=nextIds.find(candidate=>rows.some(a=>a.id===candidate));
            if(next){select(rows.findIndex(a=>a.id===next));await open(next);}
            else{openId=null;syncUrl();drawer.innerHTML='<h2>Finished this loaded queue</h2><p>No later alert remains in the current loaded results. Close this panel to change filters or load older alerts.</p><button id="aqClose" type="button">Close</button>';$('aqClose').onclick=close;}
          }else if(openId===id) open(id);
        } catch (err) { MS.toast(err.message, 'error'); } finally{saving=false;f.querySelectorAll('input,select,textarea,button').forEach(el=>el.disabled=false);}
      };
    } catch (err) {
      if(openId!==id)return;
      drawer.innerHTML = `<p class="muted">${esc(err.message)}</p>`;
    }
  }
  function close() {
    if(saving||!MS.confirmDiscard(drawerDirty))return;drawerDirty=false;
    openId = null; syncUrl();
    $('aqDrawer').hidden = true; $('aqWrap').classList.remove('drawer-open');
  }
  function save(id, body) {
    return api(`/api/alerts/${id}/workflow`, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  }
  async function acknowledge() {
    const a = rows[selected];
    if (!a || !canTriage) return;
    if (!(NEXT[status(a)] || []).includes('acknowledged')) { MS.toast(`Alert #${a.id} is ${status(a)}; it can't be acknowledged.`, 'error'); return; }
    if(saving||!MS.confirmDiscard(drawerDirty))return;
    try {
      if (a.detection_evidence?.evidence_revision) {
        drawerDirty=false;
        await open(a.id);
        MS.toast('Review the current evidence before acknowledging.', 'info');
        return;
      }
      await save(a.id, {status: 'acknowledged'});
      drawerDirty=false;
      MS.toast(`Alert #${a.id} acknowledged.`, 'success');
      await load();
      if (openId === a.id) open(a.id);
    } catch (err) { MS.toast(err.message, 'error'); }
  }

  // ---- keyboard -------------------------------------------------------------
  document.addEventListener('keydown', e => {
    if (e.ctrlKey || e.metaKey || e.altKey || MS.isTyping(e.target) || document.querySelector('dialog[open]')) {
      if (e.key === 'Escape' && e.target.id === 'fQuery') e.target.blur();
      return;
    }
    if (e.key === 'j') { select(selected + 1); e.preventDefault(); }
    else if (e.key === 'k') { select(selected - 1); e.preventDefault(); }
    else if (e.key === 'Enter' && rows[selected]) { open(rows[selected].id); e.preventDefault(); }
    else if (e.key === 'a') { acknowledge(); e.preventDefault(); }
    else if (e.key === 'x') { togglePick(selected); e.preventDefault(); }
    else if (e.key === 'Escape' && openId) { close(); }
  });

  $('aqOlder').onclick=async()=>{const b=$('aqOlder');b.disabled=true;try{await load({append:true});}catch(e){MS.toast(e.message,'error');}finally{b.disabled=false;}};

  // ---- wiring ---------------------------------------------------------------
  ['fStatus', 'fSeverity', 'fRule', 'fAssignee'].forEach(id => $(id).addEventListener('change', () => load()));
  let t;
  $('fQuery').addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => load(), 250); });
  if (canTriage) {
    $('aqSelectAll').addEventListener('click', e => {
      e.stopPropagation();
      if (e.target.checked) rows.forEach(a => picked.add(a.id)); else picked.clear();
      render();
    });
    document.querySelectorAll('#aqBulk [data-bulk]').forEach(btn => btn.addEventListener('click', async () => {
      const next = btn.dataset.bulk, word = MS.label(next).toLowerCase();
      const payload = {status: next, note: ''};
      if (next === 'resolved' || next === 'closed') {
        const fields = [{name: 'note', label: 'Note (added to every selected alert)', type: 'textarea'}];
        if (next === 'resolved') fields.unshift(MS.outcomeField());
        const form = await MS.form({title: `Mark ${picked.size} alerts ${word}`, submit: `Mark ${word}`, fields});
        if (!form) return;
        payload.note = form.note.trim();
        if (form.outcome) payload.outcome = form.outcome;
      }
      bulk(payload, word);
    }));
    $('aqBulkAssign').addEventListener('click', async () => {
      const form = await MS.form({title: `Assign ${picked.size} alerts`, submit: 'Assign',
        fields: [{name: 'assignee', label: 'Assignee (blank = unassigned)'}]});
      if (form) bulk({assignee: form.assignee.trim()}, form.assignee.trim() ? 'assigned' : 'unassigned');
    });
    $('aqBulkClear').addEventListener('click', () => { picked.clear(); render(); });
  }
  $('aqNewPill').addEventListener('click', () => { const sc = $('aqRows').closest('.table-scroll'); if (sc) sc.scrollTop = 0; pointerInList = false; load(); });
  const list = $('aqRows').closest('.table-scroll');
  list.addEventListener('mouseenter', () => { pointerInList = true; });
  list.addEventListener('mouseleave', () => { pointerInList = false; });

  (async () => {
    try {
      (await api('/api/alerts/rules')).forEach(r => $('fRule').add(new Option(MS.label(r), r)));
    } catch (e) { /* rule filter stays "All rules" */ }
    const initial = restore();
    await load();
    let previous=null;try{previous=JSON.parse(sessionStorage.getItem('mini-siem-alert-position')||'null');}catch{}
    if(previous&&previous.query===location.search){
      const wanted=Math.min(previous.loaded||500,5000);
      while(rows.length<wanted&&!$('aqOlder').hidden){const before=rows.length;await load({append:true});if(rows.length===before)break;}
    }
    if (initial) await open(+initial);
    try{const saved=JSON.parse(sessionStorage.getItem('mini-siem-alert-position')||'null');if(saved&&saved.query===location.search){const list=$('aqRows').closest('.table-scroll');if(list)list.scrollTop=saved.scroll;select(rows.findIndex(a=>a.id===saved.id));}}catch{}
    let busy = false;
    const tick = () => {
      if (busy || document.hidden) return;   // no stacked polls, none in a background tab
      busy = true;
      load({background: true}).catch(() => {}).finally(() => { busy = false; });
    };
    setInterval(tick, 15000);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) tick(); });
  })().catch(e => MS.toast(e.message, 'error'));
})();
