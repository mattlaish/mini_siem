/* 13.3 alert investigation workspace: one page per alert, built from the
   existing alert, workflow, investigation and AI APIs. No inline handlers:
   buttons use data-action (see MS.registerActions in app.js). */
(function () {
  'use strict';
  const root = document.getElementById('awRoot');
  if (!root) return;
  const id = Number(root.dataset.alertId);
  const canTriage = root.dataset.canTriage === 'yes';
  const $ = x => document.getElementById(x);
  const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  // Mirrors alert_workflow.TRANSITIONS / DONE.
  const NEXT = {new: ['acknowledged', 'investigating', 'resolved'], acknowledged: ['investigating', 'resolved'],
                investigating: ['resolved'], resolved: ['closed', 'investigating'], closed: ['investigating']};
  const DONE = ['resolved', 'closed'];
  let summary = null, alertRow = null, eventsPage = 1, saving = false, formDirty = false;
  MS.guardDraft(() => formDirty);

  async function loadSummary() {
    const [s, wf] = await Promise.all([MS.getJSON(`/api/alerts/${id}/summary?format=json`),
                                       MS.getJSON(`/api/alerts/${id}/workflow`)]);
    summary = s; alertRow = wf.alert;
    document.title = `Alert #${id} — mini-SIEM`;
    const fields = Object.entries(s.fields || {}).slice(0, 12)
      .map(([k, v]) => `<dt title="${esc(k)}">${esc(MS.label(k))}</dt><dd>${esc(v)}</dd>`).join('');
    $('awSummary').innerHTML = `
      <h2 style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
        <span class="badge sev-${esc(s.severity)}">${esc(MS.alertSeverity(s.severity))}</span>
        <span>Alert #${s.alert_id} · ${esc(MS.label(s.rule))}</span></h2>
      ${s.summary ? `<p style="font-size:13px;line-height:1.5;">${esc(s.summary)}</p>` : ''}
      ${s.reason ? `<p class="sub">Why it fired: ${esc(s.reason)}</p>` : ''}
      <dl class="aw-dl">
        <dt>Created</dt><dd>${MS.timeHTML(s.created_at, true)}</dd>
        <dt>Status</dt><dd>${esc(MS.label(s.status))}${s.outcome ? ' · ' + esc(MS.label(s.outcome)) : ''}</dd>
        <dt>Assignee</dt><dd>${esc(s.assignee || 'unassigned')}</dd>
        ${s.ticket ? `<dt>Ticket</dt><dd>${esc(s.ticket)}</dd>` : ''}
        ${(s.reported_by || []).length ? `<dt>Reported by</dt><dd>${s.reported_by.map(r => r.name
          ? `<strong>${esc(r.name)}</strong> <span class="muted mono">${esc(r.source)}</span>` : `<span class="mono">${esc(r.source)}</span>`).join(', ')}</dd>` : ''}
        <dt>Events</dt><dd>${s.evidence_ids.length}${s.evidence_ids.length ? ` · <a href="/?ids=${esc(s.evidence_ids.join(','))}">Open in Log Search</a>` : ''}</dd>
        ${fields}
      </dl>`;
    renderUpdate();
    renderEntities();
    renderAi();
    loadTree();
  }

  function treeNode(n, self) {
    const pid = n.match === 'pid' ? ' <span title="Linked by process ID, which Windows reuses" aria-label="linked by process ID">⚠</span>' : '';
    return `<span class="${self ? 'self' : ''}">${esc(n.name || '(unknown)')}</span>${pid}
      <span class="muted"> · PID ${esc(n.pid || '?')}${n.user ? ' · ' + esc(n.user) : ''} · ${MS.timeHTML(n.time)} ·
      <a href="/?ids=${esc(n.log_id)}">event #${esc(n.log_id)}</a></span>
      ${n.command_line ? `<span class="cmd">${esc(n.command_line)}</span>` : ''}`;
  }
  function treeChildren(n) {
    return n.children.length ? `<ul>${n.children.map(c => `<li>${treeNode(c)}${treeChildren(c)}</li>`).join('')}</ul>` : '';
  }
  async function loadTree() {
    const first = (summary.evidence_ids || [])[0];
    if (!first || !(summary.fields || {})['process.name']) return;
    try {
      const t = await MS.getJSON(`/api/process-tree/${first}`);
      $('awTreePanel').hidden = false;
      let html = `<li>${treeNode(t.root, true)}${treeChildren(t.root)}</li>`;
      t.ancestors.forEach(a => { html = `<li>${treeNode(a)}<ul>${html}</ul></li>`; });
      $('awTree').innerHTML = `<ul class="aw-tree">${html}</ul>`
        + (t.pid_links ? '<p class="sub">⚠ Some links use process IDs (Security 4688), which Windows reuses: treat them as likely, not certain.</p>' : '')
        + (t.truncated ? '<p class="sub">The tree is longer than shown (limits: 10 parents, 3 levels and 50 children each).</p>' : '');
      // Opened from the queue's "View process tree" link: the panel was hidden
      // when the browser handled #awTreePanel, so scroll to it now.
      if (location.hash === '#awTreePanel') $('awTreePanel').scrollIntoView({block: 'start'});
    } catch (err) { /* not a process event: keep the panel hidden */ }
  }

  function renderUpdate() {
    const box = $('awUpdate'), st = (alertRow.workflow_status || 'new').toLowerCase();
    if (!canTriage) {
      box.innerHTML = '<p class="muted">Read-only: an analyst or administrator role is needed to change alerts.</p>';
      return;
    }
    const needsReview = summary.evidence_revision && summary.reviewed_revision !== summary.evidence_revision;
    const options = [st, ...(NEXT[st] || [])].map(s => `<option value="${s}"${s === st ? ' selected' : ''}>${esc(MS.label(s))}${s === st ? ' (current)' : ''}</option>`).join('');
    const outcomes = [{value: '', label: 'Choose an outcome…'}, ...MS.OUTCOMES.map(o => ({value: o, label: MS.label(o)}))]
      .map(o => `<option value="${o.value}"${o.value === (alertRow.workflow_outcome || '') ? ' selected' : ''}>${esc(o.label)}</option>`).join('');
    box.innerHTML = `<form class="aw-form" id="awForm">
      ${needsReview ? `<label style="flex-direction:row;align-items:center;gap:6px;"><input type="checkbox" name="reviewEvidence"> I reviewed evidence revision ${esc(summary.evidence_revision)}</label>` : ''}
      <label>Status<select name="status">${options}</select></label>
      <label id="awOutcomeRow">Outcome<select name="outcome">${outcomes}</select></label>
      <label>Assignee<input name="assignee" value="${esc(alertRow.workflow_assignee || '')}" placeholder="unassigned"></label>
      <label>Note<textarea name="note" rows="3" placeholder="What you found, or why"></textarea></label>
      <div class="aw-actions"><button type="submit" class="btn-primary">Save</button><span class="status-line" id="awFormStatus"></span></div>
    </form>`;
    const f = $('awForm');
    const sync = () => {
      $('awOutcomeRow').hidden = !DONE.includes(f.status.value);
      f.outcome.required = f.status.value === 'resolved' && !DONE.includes(st);
    };
    f.status.addEventListener('change', sync); sync();
    ['input', 'change'].forEach(ev => f.addEventListener(ev, () => { formDirty = true; }));
    f.addEventListener('submit', async e => {
      e.preventDefault();
      if (saving) return;
      const body = {status: f.status.value, assignee: f.assignee.value.trim(), note: f.note.value.trim()};
      if (DONE.includes(body.status) && f.outcome.value) body.outcome = f.outcome.value;
      if (summary.evidence_revision) {
        body.evidence_revision = summary.evidence_revision;
        body.review_evidence = !!(f.reviewEvidence && f.reviewEvidence.checked);
      }
      saving = true; $('awFormStatus').textContent = 'Saving…'; $('awFormStatus').className = 'status-line';
      try {
        const r = await fetch(`/api/alerts/${id}/workflow`, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
        const d = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(d.error || `Save failed (HTTP ${r.status})`);
        formDirty = false;
        MS.toast(`Alert #${id} saved.`, 'success');
        await Promise.all([loadSummary(), loadTimeline()]);
      } catch (err) {
        $('awFormStatus').textContent = err.message; $('awFormStatus').className = 'status-line err';
      } finally { saving = false; }
    });
  }

  async function loadTimeline() {
    const d = await MS.getJSON(`/api/alerts/${id}/timeline`);
    const KIND = {alert: 'Alert', event: 'Event', workflow: 'Update', evidence: 'Evidence', ticket: 'Ticket', ai: 'AI'};
    const describe = e => {
      if (e.kind !== 'workflow') return [e.title, e.detail];
      const title = e.from === e.to ? 'Note' : `${MS.label(e.from)} → ${MS.label(e.to)}`;
      const parts = [`by ${e.actor}`, e.assignee && `assignee ${e.assignee}`, e.outcome && `outcome ${MS.label(e.outcome)}`, e.note].filter(Boolean);
      return [title, parts.join(' · ')];
    };
    $('awTimeline').innerHTML = d.entries.map(e => { const [title, detail] = describe(e);
      return `<li><span>${MS.timeHTML(e.at)}<br><span class="k">${esc(KIND[e.kind] || e.kind)}</span></span>
      <span><strong>${esc(title)}</strong>${detail ? `<br><span class="d">${esc(detail)}</span>` : ''}</span></li>`; }).join('')
      + (d.capped ? '<li class="muted">Showing the first 500 entries.</li>' : '');
  }

  async function loadEvents(page) {
    const d = await MS.getJSON(`/api/alerts/${id}/evidence-events?page=${page}`);
    eventsPage = d.page;
    if (!d.total) { $('awEvents').innerHTML = '<p class="muted">This alert has no linked events.</p>'; return; }
    const rows = d.events.map(e => e.available
      ? `<tr><td>#${e.id}</td><td>${MS.timeHTML(e.received_at)}</td><td>${e.log_source_name ? `<strong>${esc(e.log_source_name)}</strong><br>` : ''}<span class="mono">${esc(e.peer_ip || e.source_ip || '')}</span></td><td>${esc(e.hostname || e.source_ip || '')}</td><td class="msg">${esc(e.message)}</td></tr>`
      : `<tr><td>#${e.id}</td><td colspan="4" class="muted">Not available here (moved to the archive).</td></tr>`).join('');
    $('awEvents').innerHTML = `<div class="table-scroll"><table class="aw-ev"><thead><tr><th scope="col">ID</th><th scope="col">Received</th><th scope="col">Log source</th><th scope="col">Host / source</th><th scope="col">Message</th></tr></thead><tbody>${rows}</tbody></table></div>
      <div class="aw-actions" style="margin-top:8px;">
        <button type="button" class="secondary small" data-action="awPage" data-args="${MS.args(d.page - 1)}"${d.page <= 1 ? ' disabled' : ''}>Newer</button>
        <span class="muted">Page ${d.page} of ${d.pages} · ${d.total} events</span>
        <button type="button" class="secondary small" data-action="awPage" data-args="${MS.args(d.page + 1)}"${d.page >= d.pages ? ' disabled' : ''}>Older</button>
      </div>`;
  }

  function renderEntities() {
    const list = summary.entities || [];
    if (!list.length) { $('awEntities').innerHTML = '<p class="muted">No IP, host or account was found for this alert.</p>'; return; }
    $('awEntities').innerHTML = list.map((e, i) => {
      const q = new URLSearchParams({entity: e.value, entity_type: e.kind, ...summary.window, alert: id, return: location.pathname});
      return `<div class="aw-pivot"><h3><span>${esc(MS.label(e.kind))}: <span class="mono">${esc(e.value)}</span>${MS.entityTag(e.label)}</span>
        <span class="aw-actions"><button type="button" class="secondary small" data-action="awPivot" data-args="${MS.args(i)}">Look around</button>
        <a href="/entity?${esc(new URLSearchParams({kind: e.kind, value: e.value}).toString())}">Profile</a>
        <a href="/correlate?${esc(q.toString())}">Open in Investigate</a></span></h3><div id="awPivot${i}"></div></div>`;
    }).join('');
  }

  async function awPivot(i) {
    const e = summary.entities[i], box = $('awPivot' + i);
    box.innerHTML = '<p class="muted">Searching this alert\'s time window…</p>';
    try {
      const d = await MS.getJSON(`/api/alerts/${id}/pivots?${new URLSearchParams({kind: e.kind, entity: e.value})}`);
      const rows = d.events.map(ev => `<tr><td>${MS.timeHTML(ev.received_at)}</td><td>${esc([ev.source_ip, ev.destination].filter(Boolean).join(' → ') || ev.hostname || '')}</td><td class="msg">${esc(ev.message)}</td></tr>`).join('');
      const shownNote = d.evidence_count > d.events.length ? ` (showing first ${d.events.length})` : '';
      box.innerHTML = `<p class="sub">${d.evidence_count} events${d.capped ? ' (at least; more exist)' : ''}${shownNote} between ${MS.timeHTML(d.window.from)} and ${MS.timeHTML(d.window.to)}.</p>`
        + (rows ? `<div class="table-scroll"><table class="aw-ev"><tbody>${rows}</tbody></table></div>` : '');
    } catch (err) { box.innerHTML = `<p class="muted">${esc(err.message)}</p>`; }
  }

  function renderAi() {
    const text = summary.ai_analysis;
    $('awAi').innerHTML = (text ? `<div class="aw-ai">${esc(text)}</div>` : '<p class="muted">No AI triage for this alert yet.</p>')
      + (canTriage ? '<div class="aw-actions" style="margin-top:8px;"><button type="button" class="secondary" data-action="awTriage">Run AI triage</button><span class="status-line" id="awAiStatus"></span></div>' : '');
  }

  async function awTriage(button) {
    if (button) button.disabled = true;
    $('awAiStatus').textContent = 'Running…'; $('awAiStatus').className = 'status-line';
    try {
      const r = await fetch('/api/ai/triage', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({alert_id: id})});
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(d.error || `AI triage failed (HTTP ${r.status})`);
      await Promise.all([loadSummary(), loadTimeline()]);
    } catch (err) {
      $('awAiStatus').textContent = err.message; $('awAiStatus').className = 'status-line err';
      if (button) button.disabled = false;
    }
  }

  async function summaryText() {
    return (await MS.getJSON(`/api/alerts/${id}/summary?format=md`)).text;
  }
  $('awShowSummary').addEventListener('click', async () => {
    const pre = $('awSummaryText');
    if (!pre.hidden) { pre.hidden = true; $('awShowSummary').textContent = 'Show'; return; }
    try { pre.textContent = await summaryText(); pre.hidden = false; $('awShowSummary').textContent = 'Hide'; }
    catch (err) { MS.toast(err.message, 'error'); }
  });
  $('awCopy').addEventListener('click', async () => {
    const status = $('awCopyStatus');
    try {
      const text = await summaryText();
      try { await navigator.clipboard.writeText(text); status.textContent = 'Copied.'; status.className = 'status-line ok'; }
      catch (e) {
        const pre = $('awSummaryText'); pre.textContent = text; pre.hidden = false; $('awShowSummary').textContent = 'Hide';
        status.textContent = 'Copying is blocked here; select the text below.'; status.className = 'status-line';
      }
    } catch (err) { status.textContent = err.message; status.className = 'status-line err'; }
  });

  MS.registerActions({awPage: page => loadEvents(page).catch(err => MS.toast(err.message, 'error')), awPivot, awTriage});

  (async () => {
    try {
      await loadSummary();
    } catch (err) {
      $('awSummary').innerHTML = `<p>${esc(err.status === 404 ? `Alert #${id} was not found.` : err.message)}</p>`;
      ['awTimeline', 'awEvents', 'awUpdate', 'awEntities', 'awAi'].forEach(x => { $(x).innerHTML = ''; });
      return;
    }
    loadTimeline().catch(err => { $('awTimeline').innerHTML = `<li class="muted">${esc(err.message)}</li>`; });
    loadEvents(1).catch(err => { $('awEvents').innerHTML = `<p class="muted">${esc(err.message)}</p>`; });
    if (canTriage) loadExclusionDraft();
  })();

  // --- Feature B: One-click Rule Exclusion from Alert + Impact Preview ---
  let excDraft = null;
  function buildExcPredicate() {
    const items = [];
    document.querySelectorAll('#awExcConditions [data-exc-row="1"]').forEach(row => {
      const checked = row.querySelector('input[type="checkbox"]').checked;
      if (!checked) return;
      const field = row.dataset.field;
      const value = row.querySelector('input[data-key="value"]').value;
      if (field && value !== '') items.push({field, op: 'eq', value});
    });
    if (!items.length) return null;
    return items.length === 1 ? {all: items} : {all: items};
  }
  async function loadExclusionDraft() {
    const panel = $('awExclusionPanel');
    if (!panel) return;
    try {
      const d = await MS.getJSON(`/api/detection/alerts/${id}/exclusion-draft`);
      if (!d.eligible) return;
      excDraft = d;
      $('awExcRuleName').textContent = `${d.rule_name} (${d.rule_id})`;
      $('awExcExpires').value = d.default_expires_at || '';
      const condBox = $('awExcConditions');
      if (d.suggested_conditions && d.suggested_conditions.length) {
        condBox.innerHTML = d.suggested_conditions.map((c, i) => `
          <label data-exc-row="1" data-field="${esc(c.field)}" style="flex-direction:row;align-items:center;gap:8px;font-weight:400;">
            <input type="checkbox" ${i < 2 ? 'checked' : ''}>
            <span class="mono" style="min-width:120px;">${esc(c.field)}</span>
            <input type="text" data-key="value" value="${esc(c.value)}" style="flex:1;">
          </label>`).join('');
      } else {
        condBox.innerHTML = '<p class="muted">No structured fields found on this alert to suggest automatically.</p>';
      }
      panel.hidden = false;
    } catch (err) {
      // Non-admin or ineligible rule: keep panel hidden silently.
    }
  }
  if ($('awExcPreview')) {
    $('awExcPreview').addEventListener('click', async () => {
      const predicate = buildExcPredicate();
      const status = $('awExcStatus'), res = $('awExcPreviewResult');
      if (!predicate) { status.textContent = 'Select at least one condition.'; status.className = 'status-line err'; return; }
      status.textContent = 'Previewing…'; status.className = 'status-line';
      try {
        const r = await fetch(`/api/detection/alerts/${id}/exclusion/preview`, {
          method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({predicate, hours: Number($('awExcHours').value || 6)})
        });
        const d = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(d.error || `Preview failed (HTTP ${r.status})`);
        status.textContent = 'Preview ready.'; status.className = 'status-line ok';
        res.innerHTML = `Alert evidence matched: <strong>${d.evidence_matched}/${d.evidence_checked}</strong> · Recent ${d.hours}h sample matched: <strong>${d.recent_matched}/${d.recent_scanned}</strong>${d.capped ? ' (capped at 200 recent rows)' : ''}`
          + (d.samples && d.samples.length ? `<ul style="margin:6px 0 0 16px;">${d.samples.map(s => `<li>#${esc(s.id)} ${esc(s.host)}: ${esc(s.summary)}</li>`).join('')}</ul>` : '');
      } catch (err) { status.textContent = err.message; status.className = 'status-line err'; }
    });
  }
  if ($('awExcCreate')) {
    $('awExcCreate').addEventListener('click', async () => {
      const predicate = buildExcPredicate();
      const status = $('awExcStatus');
      if (!predicate) { status.textContent = 'Select at least one condition.'; status.className = 'status-line err'; return; }
      const reason = $('awExcReason').value.trim();
      if (!reason) { status.textContent = 'Enter a reason for this exclusion.'; status.className = 'status-line err'; return; }
      $('awExcCreate').disabled = true; status.textContent = 'Saving…'; status.className = 'status-line';
      try {
        const r = await fetch(`/api/detection/alerts/${id}/exclusion`, {
          method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({
            id: excDraft?.default_id,
            config_revision: excDraft?.config_revision,
            reason,
            ticket: $('awExcTicket').value.trim(),
            expires_at: $('awExcExpires').value.trim(),
            predicate
          })
        });
        const d = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(d.error || `Save failed (HTTP ${r.status})`);
        status.textContent = `Exclusion ${d.exclusion.id} added to ${d.rule_id}.`; status.className = 'status-line ok';
        MS.toast(`Exclusion added to ${d.rule_id}.`, 'success');
        if (excDraft) excDraft.config_revision = d.config_revision;
      } catch (err) {
        status.textContent = err.message; status.className = 'status-line err';
        $('awExcCreate').disabled = false;
      }
    });
  }

  // ── External reputation lookup directly from alert workspace ─────────────
  const awRepPanel = $('awReputationPanel');
  if (awRepPanel) {
    const repInput = $('awRepInput');
    const repProvidersEl = $('awRepProviders');
    const repQuickEl = $('awRepQuick');
    const repConfirm = $('awRepConfirm');
    const repCheckBtn = $('awRepCheck');
    const repStatus = $('awRepStatus');
    const repResult = $('awRepResult');

    function repBadgeStyle(verdict) {
      if (verdict === 'malicious') return 'background:#b91c1c;color:#fff;';
      if (verdict === 'suspicious') return 'background:#b45309;color:#fff;';
      if (verdict === 'clean') return 'background:#15803d;color:#fff;';
      return 'background:#475569;color:#fff;';
    }

    async function loadAwRepProviders() {
      try {
        const r = await fetch('/api/ioc-reputation/providers');
        const d = await r.json();
        const items = (d.providers || []).filter(p => p.enabled && p.has_key);
        if (!items.length) {
          repProvidersEl.innerHTML = '<span class="muted">No enabled providers yet. Configure keys in Threat Intelligence.</span>';
          return;
        }
        repProvidersEl.innerHTML = items.map(p =>
          `<label style="display:inline-flex;align-items:center;gap:4px;"><input type="checkbox" name="awRepProvider" value="${esc(p.id)}" checked> ${esc(p.label)}</label>`
        ).join('');
      } catch (_e) {
        repProvidersEl.innerHTML = '<span class="muted">Could not load providers.</span>';
      }
    }

    function collectQuickCandidates() {
      const seen = new Set();
      const ipRe = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
      const roots = [document.getElementById('awEntities'), document.querySelector('.table-scroll')];
      roots.forEach(node => {
        if (!node) return;
        const matches = (node.textContent || '').match(ipRe) || [];
        matches.forEach(ip => { if (seen.size < 8) seen.add(ip); });
      });
      if (!seen.size || !repQuickEl) return;
      repQuickEl.innerHTML = Array.from(seen).map(ip =>
        `<button type="button" class="secondary" style="font-size:12px;padding:2px 6px;" data-rep-fill="${esc(ip)}">${esc(ip)}</button>`
      ).join('');
      repQuickEl.querySelectorAll('[data-rep-fill]').forEach(btn => {
        btn.addEventListener('click', () => {
          repInput.value = btn.dataset.repFill || '';
          repInput.focus();
        });
      });
      if (!repInput.value && seen.size) {
        repInput.value = Array.from(seen)[0];
      }
    }

    if (repCheckBtn) {
      repCheckBtn.addEventListener('click', async () => {
        const indicator = (repInput.value || '').trim();
        if (!indicator) {
          repStatus.textContent = 'Enter an IP, domain, or hash.'; repStatus.className = 'status-line err'; return;
        }
        const selected = Array.from(awRepPanel.querySelectorAll('input[name="awRepProvider"]:checked')).map(el => el.value);
        if (!selected.length) {
          repStatus.textContent = 'No enabled provider selected.'; repStatus.className = 'status-line err'; return;
        }
        repCheckBtn.disabled = true;
        repStatus.textContent = 'Checking reputation…'; repStatus.className = 'status-line';
        try {
          const r = await fetch('/api/ioc-reputation/lookup', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
              indicator, indicator_type: 'auto',
              providers: selected,
              public_confirm: Boolean(repConfirm && repConfirm.checked),
            }),
          });
          const d = await r.json().catch(() => ({}));
          if (!r.ok) throw new Error(d.error || `Lookup failed (HTTP ${r.status})`);
          repStatus.textContent = '';
          repResult.innerHTML = (d.results || []).map(res => {
            if (!res.ok) {
              return `<div style="border:1px solid var(--border,#cbd5e1);border-radius:6px;padding:6px 8px;margin-top:4px;"><strong>${esc(res.label || res.provider)}</strong> <span style="font-size:11px;padding:1px 6px;border-radius:999px;background:#64748b;color:#fff;">error</span><div class="muted">${esc(res.error || 'Failed')}</div></div>`;
            }
            const v = res.verdict || 'unknown';
            return `<div style="border:1px solid var(--border,#cbd5e1);border-radius:6px;padding:6px 8px;margin-top:4px;"><strong>${esc(res.label || res.provider)}</strong> <span style="font-size:11px;padding:1px 6px;border-radius:999px;${repBadgeStyle(v)}">${esc(v)}</span>${res.cached ? ' <small class="muted">(cached)</small>' : ''}<div>${esc(res.summary || '')}</div></div>`;
          }).join('');
        } catch (err) {
          repStatus.textContent = err.message; repStatus.className = 'status-line err';
        } finally {
          repCheckBtn.disabled = false;
        }
      });
    }

    loadAwRepProviders();
    setTimeout(collectQuickCandidates, 800);
  }
})();
