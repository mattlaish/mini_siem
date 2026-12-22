/* 13.4 entity profile page: /entity?kind=ip|host|account&value=...&days=7 */
(function () {
  'use strict';
  const root = document.getElementById('enRoot');
  if (!root) return;
  const $ = id => document.getElementById(id);
  const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  const num = n => Number(n || 0).toLocaleString();
  const KIND = {ip: 'IP address', host: 'Host', account: 'Account'};
  const GROUPS = {hosts: 'Hosts', accounts: 'Accounts', source_ips: 'Source IPs', destinations: 'Destinations'};
  const form = $('enForm');
  const canEdit = ['admin', 'analyst'].includes(document.body.dataset.role);
  const IMPORTANCE = ['low', 'medium', 'high', 'critical'];
  const params = new URLSearchParams(location.search);
  let days = Number(params.get('days')) || 7;

  function link(kind, value) {
    const u = new URLSearchParams({kind, value, days});
    return `/entity?${u}`;
  }
  function linkKind(group) { return {hosts: 'host', accounts: 'account', source_ips: 'ip', destinations: 'ip'}[group]; }
  function isIp(v) { return /^[0-9.]+$|:/.test(String(v)); }

  function chart(perDay, box) {
    const max = Math.max(1, ...perDay.map(d => d.count));
    box.textContent = '';
    const plot = document.createElement('div'); plot.className = 'en-plot'; box.appendChild(plot);
    const tip = document.createElement('div'); tip.className = 'en-tip'; tip.hidden = true; box.appendChild(tip);
    perDay.forEach(d => {
      const col = document.createElement('div'); col.className = 'en-col'; col.tabIndex = 0;
      col.setAttribute('role', 'img'); col.setAttribute('aria-label', `${d.day}: ${d.count} events`);
      const bar = document.createElement('span'); bar.style.height = (d.count / max * 100) + '%'; col.appendChild(bar); plot.appendChild(col);
      const show = () => {
        tip.textContent = `${num(d.count)} event${d.count === 1 ? '' : 's'} · ${d.day}`; tip.hidden = false;
        const b = box.getBoundingClientRect(), c = col.getBoundingClientRect();
        tip.style.left = Math.min(Math.max(0, c.left - b.left + c.width / 2 - tip.offsetWidth / 2), b.width - tip.offsetWidth) + 'px';
      };
      ['pointerenter', 'focus'].forEach(k => col.addEventListener(k, show));
      ['pointerleave', 'blur'].forEach(k => col.addEventListener(k, () => { tip.hidden = true; }));
    });
    const axis = document.createElement('div'); axis.className = 'en-x';
    [perDay[0], perDay[perDay.length - 1]].forEach(d => { const s = document.createElement('span'); s.textContent = d.day.slice(5); axis.appendChild(s); });
    box.appendChild(axis);
  }

  function render(p) {
    const together = Object.entries(p.together || {});
    const investigate = new URLSearchParams({entity: p.value, entity_type: p.kind, from: p.window.from, to: p.window.to});
    $('enBody').innerHTML = `
      <h2 style="margin:0 0 4px;">${esc(KIND[p.kind])}: <span class="mono" style="font-size:inherit;">${esc(p.value)}</span>${MS.entityTag(p.label)}</h2>
      <div id="enLabel"></div>
      <p class="sub">${esc(MS.fmtTime(p.window.from))} to ${esc(MS.fmtTime(p.window.to))} · by ${esc(p.clock)} ·
        <a href="/correlate?${esc(investigate.toString())}">Open in Investigate</a></p>
      ${p.capped ? `<p class="sub">More than ${num(p.events)} events matched; figures below are from the newest ${num(p.events)}.</p>` : ''}
      ${p.incomplete.length ? `<p class="sub">Some parts took too long and are left out: ${esc(p.incomplete.join(', '))}.</p>` : ''}
      ${p.signals.length ? `<ul class="en-signals" aria-label="Signals">${p.signals.map(s => `<li><span aria-hidden="true">⚠</span><span>${esc(s.text)}</span></li>`).join('')}</ul>` : ''}
      <div class="en-tiles">
        <div class="en-tile"><div class="l">Events</div><div class="v">${num(p.events)}${p.capped ? '+' : ''}</div></div>
        <div class="en-tile"><div class="l">First seen</div><div class="v">${p.first_seen ? MS.timeHTML(p.first_seen) : '—'}</div></div>
        <div class="en-tile"><div class="l">Last seen</div><div class="v">${p.last_seen ? MS.timeHTML(p.last_seen, true) : '—'}</div></div>
        <div class="en-tile"><div class="l">Open alerts</div><div class="v">${num(p.alerts.open)}${p.alerts.highest_open_severity ? ` <span class="badge sev-${esc(p.alerts.highest_open_severity)}">${esc(MS.alertSeverity(p.alerts.highest_open_severity))}</span>` : ''}</div></div>
      </div>
      <div class="en-grid">
        <div class="panel"><h2>Events per day</h2><div class="en-chart" id="enChart"></div></div>
        <div class="panel"><h2>Related alerts</h2>${p.alerts.recent.length ? `<table class="en-table"><thead><tr><th scope="col">Alert</th><th scope="col">Rule</th><th scope="col">Status</th></tr></thead><tbody>${
          p.alerts.recent.map(a => `<tr><td><a href="/alerts/${a.id}">#${a.id}</a><br>${MS.timeHTML(a.created_at)}</td><td><span class="badge sev-${esc(a.severity)}">${esc(MS.alertSeverity(a.severity))}</span> ${esc(MS.label(a.rule))}</td><td>${esc(MS.label(a.status))}</td></tr>`).join('')}</tbody></table>
          <p class="sub">${num(p.alerts.total)} related in this window${p.alerts.scan_capped ? ' (from the newest 20,000 alerts)' : ''}.</p>` : '<p class="muted">No related alerts in this window.</p>'}</div>
        ${together.map(([group, rows]) => `<div class="panel"><h2>${esc(GROUPS[group] || group)} seen with it</h2><table class="en-table"><tbody>${
          rows.map(r => { const k = linkKind(group), ok = k !== 'ip' || isIp(r.value);
            return `<tr><td>${ok ? `<a href="${esc(link(k, r.value))}">${esc(r.value)}</a>` : esc(r.value)}</td><td class="n">${num(r.count)}</td></tr>`; }).join('')}</tbody></table></div>`).join('')}
        <div class="panel"><h2>Reported by</h2>${p.sources.length ? `<table class="en-table"><thead><tr><th scope="col">Sender</th><th scope="col">App</th><th scope="col" class="n">Events</th></tr></thead><tbody>${
          p.sources.map(s => `<tr><td class="mono">${esc(s.peer || '—')}</td><td>${esc(s.app || '—')}</td><td class="n">${num(s.count)}</td></tr>`).join('')}</tbody></table>` : '<p class="muted">No events in this window.</p>'}</div>
        ${p.threat_intel ? `<div class="panel"><h2>Threat intelligence</h2>${p.threat_intel.indicators.length
          ? `<p>Listed by ${p.threat_intel.indicators.length} indicator${p.threat_intel.indicators.length === 1 ? '' : 's'} · ${num(p.threat_intel.matches)} recorded matches.</p><table class="en-table"><tbody>${
            p.threat_intel.indicators.map(i => `<tr><td>${esc(i.threat || '—')}</td><td>${esc(i.source || '')}</td><td>${esc(MS.alertSeverity(i.severity))}${i.enabled ? '' : ' · disabled'}</td></tr>`).join('')}</tbody></table>`
          : '<p class="muted">Not listed by any threat-intelligence indicator.</p>'}</div>` : ''}
      </div>`;
    chart(p.per_day, $('enChart'));
    renderLabel(p);
  }

  function renderLabel(p) {
    const l = p.label, box = $('enLabel');
    const facts = l ? `<p class="sub" style="margin:2px 0 8px;">Analyst label: <strong>${esc(l.label)}</strong> · importance ${esc(l.criticality)}`
      + (l.owner ? ` · owner ${esc(l.owner)}` : '') + ` · by ${esc(l.updated_by)} ${MS.timeHTML(l.updated_at)}`
      + (l.note ? `<br>${esc(l.note)}` : '') + '</p>' : '';
    if (!canEdit) { box.innerHTML = facts; return; }
    box.innerHTML = facts + `<details${l ? '' : ' open'} style="margin:0 0 12px;"><summary>${l ? 'Edit label' : 'Add an analyst label'}</summary>
      <form id="enLabelForm" class="en-bar" style="margin:8px 0 0;align-items:flex-end;">
        <label>Label<br><input name="label" maxlength="60" required value="${esc(l ? l.label : '')}" placeholder="Domain controller"></label>
        <label>Importance<br><select name="criticality">${IMPORTANCE.map(i => `<option value="${i}"${(l ? l.criticality : 'medium') === i ? ' selected' : ''}>${i}</option>`).join('')}</select></label>
        <label>Owner<br><input name="owner" maxlength="120" value="${esc(l ? l.owner : '')}" placeholder="IT operations"></label>
        <label style="flex:1 1 240px;">Note<br><input name="note" maxlength="500" style="width:100%;" value="${esc(l ? l.note : '')}" placeholder="Why it matters"></label>
        <button type="submit" class="btn-primary">Save label</button>
        ${l ? '<button type="button" class="secondary" id="enLabelRemove">Remove</button>' : ''}
        <span class="status-line" id="enLabelStatus"></span>
      </form></details>`;
    const f = $('enLabelForm'), url = `/api/entity-labels/${encodeURIComponent(p.kind)}/${encodeURIComponent(p.value)}`;
    const send = async (method, body) => {
      $('enLabelStatus').textContent = 'Saving…'; $('enLabelStatus').className = 'status-line';
      try {
        const r = await fetch(url, {method, headers: {'Content-Type': 'application/json'}, body: body ? JSON.stringify(body) : undefined});
        const d = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(d.error || `Request failed (HTTP ${r.status})`);
        MS.toast(method === 'DELETE' ? 'Label removed.' : 'Label saved.', 'success');
        load();
      } catch (err) { $('enLabelStatus').textContent = err.message; $('enLabelStatus').className = 'status-line err'; }
    };
    f.addEventListener('submit', e => { e.preventDefault();
      send('PUT', {label: f.label.value, criticality: f.criticality.value, owner: f.owner.value, note: f.note.value}); });
    if ($('enLabelRemove')) $('enLabelRemove').addEventListener('click', () => send('DELETE'));
  }

  async function load() {
    const kind = form.kind.value, value = form.value.value.trim();
    if (!value) return;
    root.querySelectorAll('[data-days]').forEach(b => b.setAttribute('aria-pressed', String(Number(b.dataset.days) === days)));
    history.replaceState({}, '', `/entity?${new URLSearchParams({kind, value, days})}`);
    document.title = `${value} — mini-SIEM`;
    $('enBody').innerHTML = '<p class="muted">Reading stored events…</p>';
    const to = new Date(), from = new Date(to.getTime() - days * 86400000);
    try {
      render(await MS.getJSON(`/api/entities/${encodeURIComponent(kind)}/${encodeURIComponent(value)}?${new URLSearchParams({from: from.toISOString(), to: to.toISOString()})}`));
    } catch (err) { $('enBody').innerHTML = `<p>${esc(err.message)}</p>`; }
  }
  form.addEventListener('submit', e => { e.preventDefault(); load(); });
  root.querySelectorAll('[data-days]').forEach(b => b.addEventListener('click', () => { days = Number(b.dataset.days); load(); }));
  if (params.get('kind') && KIND[params.get('kind')]) form.kind.value = params.get('kind');
  if (params.get('value')) { form.value.value = params.get('value'); load(); }
})();
