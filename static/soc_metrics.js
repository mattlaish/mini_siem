/* 13.6 SOC metrics page. One single-series bar chart (alerts per day) with a
   hover/focus tooltip and a table view; everything else is tiles and tables.
   Text is set with textContent or escaped; no inline handlers. */
(function () {
  'use strict';
  const root = document.getElementById('smRoot');
  if (!root) return;
  const $ = id => document.getElementById(id);
  const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  const num = n => Number(n || 0).toLocaleString();
  const pct = v => v == null ? '—' : Math.round(v * 100) + '%';
  const alerts = n => `${num(n)} alert${Number(n) === 1 ? '' : 's'}`;
  const SEVERITY_ORDER = ['emergency', 'alert', 'critical', 'error', 'warning', 'notice', 'informational', 'debug'];
  let current = '30d';

  function duration(seconds) {
    if (seconds == null) return '—';
    if (seconds < 90) return Math.round(seconds) + ' s';
    if (seconds < 90 * 60) return Math.round(seconds / 60) + ' min';
    if (seconds < 36 * 3600) return (seconds / 3600).toFixed(1).replace(/\.0$/, '') + ' h';
    return (seconds / 86400).toFixed(1).replace(/\.0$/, '') + ' d';
  }
  function queue(params) { return '/security-alerts?' + new URLSearchParams(params).toString(); }

  function tiles(d) {
    const outcomes = d.outcomes || {}, recorded = Object.entries(outcomes).filter(([k]) => k !== 'not_recorded');
    const recordedTotal = recorded.reduce((a, [, v]) => a + v, 0);
    const noise = (outcomes.false_positive || 0) + (outcomes.benign || 0);
    const items = [
      ['Alerts created', num(d.volume.total), `in the last ${d.days} days`, queue({status: 'all'})],
      ['Open now', num(d.backlog.open_total), d.backlog.oldest_created_at ? `oldest ${MS.fmtAgo(d.backlog.oldest_created_at)}` : 'none waiting', queue({status: 'open'})],
      ['Time to acknowledge', duration(d.time_to_acknowledge.median_seconds), `median · 90% within ${duration(d.time_to_acknowledge.p90_seconds)} · ${alerts(d.time_to_acknowledge.count)}`],
      ['Time to resolve', duration(d.time_to_resolve.median_seconds), `median · 90% within ${duration(d.time_to_resolve.p90_seconds)} · ${alerts(d.time_to_resolve.count)}`],
      ['False positive or benign', recordedTotal ? pct(noise / recordedTotal) : '—', recordedTotal ? `of ${num(recordedTotal)} resolved with an outcome` : 'no outcomes recorded yet'],
      ['Reopened by new evidence', num(d.renotifications), 'not counted as resolve time'],
    ];
    $('smTiles').innerHTML = items.map(([l, v, s, href]) => `<div class="sm-tile"><div class="l">${esc(l)}</div>
      <div class="v">${href ? `<a href="${esc(href)}">${esc(v)}</a>` : esc(v)}</div><div class="s">${esc(s)}</div></div>`).join('');
  }

  function niceMax(v) {
    if (v <= 5) return 5;
    const p = Math.pow(10, Math.floor(Math.log10(v))), f = v / p;
    return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p;
  }
  function chart(d) {
    const days = d.volume.per_day, max = niceMax(Math.max(0, ...days.map(x => x.total)));
    $('smVolumeSub').textContent = `${alerts(d.volume.total)}. Hover or focus a bar for the split by severity.`;
    const box = $('smChart');
    box.textContent = '';
    [0, 0.5, 1].forEach(f => {
      const top = `calc(${(1 - f) * 100}% - ${(1 - f) * 22}px)`;
      const line = document.createElement('div'); line.className = 'sm-grid-line'; line.style.top = top; box.appendChild(line);
      const tick = document.createElement('div'); tick.className = 'sm-tick'; tick.style.top = top; tick.textContent = num(max * f); box.appendChild(tick);
    });
    const plot = document.createElement('div'); plot.className = 'sm-plot'; box.appendChild(plot);
    const tip = document.createElement('div'); tip.className = 'sm-tip'; tip.hidden = true; box.appendChild(tip);
    const show = (col, day) => {
      tip.textContent = '';
      const strong = document.createElement('strong'); strong.textContent = alerts(day.total); tip.appendChild(strong);
      tip.appendChild(document.createTextNode(' · ' + day.day));
      SEVERITY_ORDER.filter(s => day.by_severity[s]).forEach(s => {
        const row = document.createElement('div'); row.textContent = `${num(day.by_severity[s])} ${MS.alertSeverity(s)}`; tip.appendChild(row);
      });
      tip.hidden = false;
      const b = box.getBoundingClientRect(), c = col.getBoundingClientRect();
      const left = Math.min(Math.max(0, c.left - b.left + c.width / 2 - tip.offsetWidth / 2), b.width - tip.offsetWidth);
      tip.style.left = left + 'px'; tip.style.top = '0px';
    };
    days.forEach(day => {
      const col = document.createElement('div'); col.className = 'sm-col'; col.tabIndex = 0;
      col.setAttribute('role', 'img'); col.setAttribute('aria-label', `${day.day}: ${alerts(day.total)}`);
      const bar = document.createElement('span'); bar.style.height = (max ? day.total / max * 100 : 0) + '%';
      col.appendChild(bar); plot.appendChild(col);
      ['pointerenter', 'focus'].forEach(k => col.addEventListener(k, () => show(col, day)));
      ['pointerleave', 'blur'].forEach(k => col.addEventListener(k, () => { tip.hidden = true; }));
    });
    const axis = document.createElement('div'); axis.className = 'sm-x'; box.appendChild(axis);
    [0, Math.floor((days.length - 1) / 2), days.length - 1].forEach((i, n) => {
      const s = document.createElement('span'); s.textContent = days[i].day.slice(5);
      s.style.left = n === 0 ? '0' : n === 2 ? 'auto' : '50%'; if (n === 2) s.style.right = '0'; if (n === 1) s.style.transform = 'translateX(-50%)';
      axis.appendChild(s);
    });
    $('smVolumeTable').innerHTML = `<table class="sm-table"><thead><tr><th scope="col">Day</th><th scope="col" class="n">Alerts</th>${
      SEVERITY_ORDER.filter(s => d.volume.by_severity[s]).map(s => `<th scope="col" class="n">${esc(MS.alertSeverity(s))}</th>`).join('')}</tr></thead><tbody>${
      days.slice().reverse().map(x => `<tr><td>${esc(x.day)}</td><td class="n">${num(x.total)}</td>${
        SEVERITY_ORDER.filter(s => d.volume.by_severity[s]).map(s => `<td class="n">${num(x.by_severity[s])}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
  }

  function hbars(entries, linkFor) {
    const max = Math.max(1, ...entries.map(([, v]) => v));
    return `<div class="sm-hbar">${entries.map(([label, value, key]) => `<span>${linkFor ? `<a href="${esc(linkFor(key))}">${esc(label)}</a>` : esc(label)}</span>
      <span class="track"><span class="fill" style="width:${value ? Math.max(1, value / max * 100) : 0}%"></span><span>${num(value)}</span></span>`).join('')}</div>`;
  }
  function backlog(d) {
    const b = d.backlog;
    if (!b.open_total) { $('smBacklog').innerHTML = '<p class="muted">No open alerts.</p>'; return; }
    $('smBacklog').innerHTML = '<h3 style="font-size:12.5px;margin:4px 0 6px;">By status</h3>'
      + hbars(['new', 'acknowledged', 'investigating'].map(s => [MS.label(s), b.by_status[s] || 0, s]), s => queue({status: s}))
      + '<h3 style="font-size:12.5px;margin:14px 0 6px;">By age</h3>'
      + hbars([['Under 1 hour', b.by_age.under_1h], ['1 hour to 1 day', b.by_age.under_1d], ['1 to 7 days', b.by_age.under_7d], ['Older than 7 days', b.by_age.older]]);
  }
  function outcomes(d) {
    const o = d.outcomes || {};
    const order = [...MS.OUTCOMES, 'not_recorded'].filter(k => o[k]);
    $('smOutcomes').innerHTML = order.length
      ? hbars(order.map(k => [k === 'not_recorded' ? 'Not recorded' : MS.label(k), o[k]]))
        + (o.not_recorded ? '<p class="sub" style="margin-top:8px;">"Not recorded" are alerts resolved before outcomes were required, or closed without one.</p>' : '')
      : '<p class="muted">No alerts from this window are resolved yet.</p>';
  }
  function workload(d) {
    $('smWorkload').innerHTML = d.workload.length ? `<table class="sm-table"><thead><tr><th scope="col">Assignee</th><th scope="col" class="n">Open now</th><th scope="col" class="n">Resolved</th></tr></thead><tbody>${
      d.workload.map(w => `<tr><td>${esc(w.assignee === 'unassigned' ? 'Unassigned' : w.assignee)}</td><td class="n">${num(w.open)}</td><td class="n">${num(w.resolved)}</td></tr>`).join('')}</tbody></table>`
      : '<p class="muted">Nothing open or resolved in this window.</p>';
  }
  const isAdmin = document.body.dataset.role === 'admin';
  function noisyForm(t) {
    const f = $('smNoisyForm');
    if (!isAdmin || !f) return;
    f.hidden = false;
    if (document.activeElement && f.contains(document.activeElement)) return;
    f.min_resolved.value = t.min_resolved; f.share.value = Math.round(t.share * 100);
  }
  if (isAdmin && $('smNoisyForm')) $('smNoisyForm').addEventListener('submit', async e => {
    e.preventDefault();
    const f = e.target, status = $('smNoisyStatus');
    status.textContent = 'Saving…'; status.className = 'status-line';
    try {
      const r = await fetch('/api/soc/metrics/noisy-threshold', {method: 'PUT', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({min_resolved: Number(f.min_resolved.value), share: Number(f.share.value) / 100})});
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(d.error || `Save failed (HTTP ${r.status})`);
      status.textContent = 'Saved.'; status.className = 'status-line ok';
      load(current);
    } catch (err) { status.textContent = err.message; status.className = 'status-line err'; }
  });
  function rules(d) {
    const t = d.noisy_threshold;
    noisyForm(t);
    $('smRulesSub').textContent = `Alerts created in the window, busiest rules first${d.rules_total > d.rules.length ? ` (top ${d.rules.length} of ${d.rules_total})` : ''}. `
      + `A rule is marked noisy when at least ${t.min_resolved} of its resolved alerts have an outcome and ${Math.round(t.share * 100)}% or more of them are false positive or benign.`;
    $('smRules').innerHTML = d.rules.length ? `<table class="sm-table"><thead><tr><th scope="col">Rule</th><th scope="col" class="n">Alerts</th><th scope="col" class="n">Resolved</th>
      <th scope="col" class="n">False positive or benign</th><th scope="col" class="n">Sent to tickets</th><th scope="col" class="n">Median time to resolve</th><th scope="col">Last fired</th></tr></thead><tbody>${
      d.rules.map(r => `<tr><td><a href="${esc(queue({status: 'all', rule: r.rule}))}">${esc(MS.label(r.rule))}</a>${r.noisy ? ' <span class="sm-noisy" title="Mostly false positive or benign: review or tune this rule"><span aria-hidden="true">⚠</span>Noisy</span> <a href="/detection-rules" style="font-size:11.5px;">Tune</a>' : ''}</td>
        <td class="n">${num(r.alerts)}</td><td class="n">${num(r.resolved)}</td><td class="n">${r.with_outcome ? `${pct(r.noise_share)} <span class="muted">of ${num(r.with_outcome)}</span>` : '—'}</td>
        <td class="n">${pct(r.ticketed_share)}</td><td class="n">${duration(r.median_resolve_seconds)}</td><td>${MS.timeHTML(r.last_fired)}</td></tr>`).join('')}</tbody></table>`
      : '<p class="muted">No alerts in this window.</p>';
  }

  async function load(windowKey) {
    current = windowKey;
    root.querySelectorAll('[data-window]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.window === windowKey)));
    $('smUpdated').textContent = 'Loading…';
    try {
      const d = await MS.getJSON('/api/soc/metrics?window=' + encodeURIComponent(windowKey));
      if (current !== windowKey) return;
      tiles(d); chart(d); backlog(d); outcomes(d); workload(d); rules(d);
      $('smUpdated').textContent = `Updated ${MS.fmtAgo(d.generated_at)} · refreshed at most once a minute`;
    } catch (err) {
      $('smUpdated').textContent = err.message;
    }
  }
  root.querySelectorAll('[data-window]').forEach(b => b.addEventListener('click', () => load(b.dataset.window)));
  $('smTableToggle').addEventListener('click', () => {
    const table = $('smVolumeTable'), open = table.hidden;
    table.hidden = !open; $('smTableToggle').setAttribute('aria-expanded', String(open));
    $('smTableToggle').textContent = open ? 'Hide table' : 'Show as table';
  });
  load(current);
})();
