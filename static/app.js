/* mini-SIEM shell behaviors: mobile nav drawer + light/dark theme toggle.
   Kept external (not inline) so the pages can run under a strict CSP. */
(function () {
  'use strict';

  // ---- theme ----------------------------------------------------------
  var root = document.documentElement;
  function stored() { try { return localStorage.getItem('mini-siem-theme'); } catch (e) { return null; } }
  function apply(mode) {
    if (mode === 'light' || mode === 'dark') root.setAttribute('data-theme', mode);
    else root.removeAttribute('data-theme');
  }
  function current() {
    var attr = root.getAttribute('data-theme');
    if (attr) return attr;
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  apply(stored());

  document.addEventListener('DOMContentLoaded', function () {
    var btn = document.getElementById('themeToggle');
    if (btn) {
      var label = function () {
        var d = current() === 'dark';
        btn.textContent = d ? '☀ Light' : '☾ Dark';
        btn.setAttribute('aria-label', d ? 'Switch to light theme' : 'Switch to dark theme');
      };
      label();
      btn.addEventListener('click', function () {
        var next = current() === 'dark' ? 'light' : 'dark';
        apply(next);
        try { localStorage.setItem('mini-siem-theme', next); } catch (e) {}
        label();
      });
    }

    // ---- mobile nav drawer -------------------------------------------
    var app = document.getElementById('app');
    var ham = document.getElementById('hamburger');
    var scrim = document.getElementById('navScrim');
    function setOpen(open) {
      if (!app) return;
      app.classList.toggle('nav-open', open);
      if (ham) ham.setAttribute('aria-expanded', open ? 'true' : 'false');
    }
    if (ham) ham.addEventListener('click', function () { setOpen(!app.classList.contains('nav-open')); });
    if (scrim) scrim.addEventListener('click', function () { setOpen(false); });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape') setOpen(false); });
    // Close the drawer after following a nav link on mobile.
    var nav = document.getElementById('primaryNav');
    if (nav) nav.addEventListener('click', function (e) { if (e.target.closest('a')) setOpen(false); });
  });
}());

/* Shared UI helpers (window.MS): one time format, toasts, form dialog,
   live ingestion status and keyboard search focus. */
(function () {
  'use strict';
  var MS = window.MS = window.MS || {};
  const drafts = [];
  MS.guardDraft = function (check) { drafts.push(check); };
  MS.confirmDiscard = function (dirty) { return !dirty || window.confirm('Discard unsaved changes?'); };
  let leaving = false;
  window.addEventListener('beforeunload', function (e) {
    if (!leaving && drafts.some(check => check())) { e.preventDefault(); e.returnValue=''; }
  });
  document.addEventListener('click', function (e) {
    const a=e.target.closest && e.target.closest('a[href]');
    if(!a||e.defaultPrevented||e.ctrlKey||e.metaKey||e.shiftKey||e.altKey||a.target==='_blank'||a.hasAttribute('download'))return;
    const u=new URL(a.href,location.href);
    if(u.origin===location.origin&&u.pathname===location.pathname&&u.search===location.search)return;
    if(!MS.confirmDiscard(drafts.some(check=>check()))){e.preventDefault();e.stopImmediatePropagation();return;}
    leaving=true;setTimeout(()=>{leaving=false;},1000);
  },true);
  MS.sessionEnded = false;
  function sessionEndedError() {
    const error = new Error('Your session has ended. Sign in again to continue.');
    error.status = 401;
    return error;
  }
  function markSessionEnded() {
    if (MS.sessionEnded) return;
    MS.sessionEnded = true;
    const box = document.createElement('div');
    box.id = 'sessionEndedNotice';
    box.setAttribute('role', 'alert');
    box.textContent = 'Your session has ended. Displayed monitoring data is stale. ';
    const link = document.createElement('a');
    link.href = '/login?next=' + encodeURIComponent(location.pathname + location.search);
    link.textContent = 'Sign in again';
    box.append(link);
    (document.querySelector('.wrap') || document.body).prepend(box);
    const problems = document.getElementById('refreshProblems');
    if (problems) problems.replaceChildren();
    document.dispatchEvent(new CustomEvent('ms:session-ended'));
  }
  const refreshStates = new Map();
  MS.read = async function (name,url,options,retry) {
    let state=refreshStates.get(name)||{};refreshStates.set(name,state);
    const sequence=state.sequence=(state.sequence||0)+1;
    try {
      const r=await fetch(url,options);
      if(!r.ok)throw new Error('Request failed ('+r.status+')');
      const data=await r.json();
      if(state.sequence===sequence){state.at=new Date().toISOString();state.error='';}
      return data;
    } catch(e) {
      if(state.sequence===sequence){state.error=e.message;state.retry=retry;}throw e;
    } finally {
      let box=document.getElementById('refreshProblems');
      if(!box){box=document.createElement('div');box.id='refreshProblems';box.setAttribute('role','status');(document.querySelector('.wrap')||document.body).prepend(box);}
      box.replaceChildren();
      if (!MS.sessionEnded) refreshStates.forEach((s,label)=>{
        if(!s.error)return;
        const p=document.createElement('p');p.textContent=label+' could not refresh. Keeping the last displayed data. Last successful check: '+(s.at?MS.fmtTime(s.at):'not yet confirmed')+'. ';
        if(s.retry){const b=document.createElement('button');b.type='button';b.textContent='Retry';b.onclick=()=>Promise.resolve(s.retry()).catch(()=>{});p.append(b);}box.append(p);
      });
    }
  };

  // ---- time --------------------------------------------------------------
  function pad(n) { return String(n).padStart(2, '0'); }
  function parse(iso) {
    if (!iso) return null;
    var d = new Date(iso);
    return isNaN(d.getTime()) ? null : d;
  }
  MS.fmtTime = function (iso) {           // local, unambiguous, 24h
    var d = parse(iso);
    if (!d) return iso ? String(iso) : '—';
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' +
      pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  };
  MS.fmtAgo = function (iso) {
    var d = parse(iso);
    if (!d) return '';
    var s = Math.max(0, Math.round((Date.now() - d.getTime()) / 1000));
    if (s < 60) return s + 's ago';
    if (s < 3600) return Math.round(s / 60) + ' min ago';
    if (s < 86400) return Math.round(s / 3600) + ' h ago';
    return Math.round(s / 86400) + ' d ago';
  };
  MS.utcTitle = function (iso) { var d = parse(iso); return d ? 'UTC ' + d.toISOString().replace('T', ' ').replace('.000Z', 'Z') : ''; };
  MS.timeHTML = function (iso, withAgo) {  // escaped markup for innerHTML tables
    var d = parse(iso);
    if (!d) return '—';
    var ago = withAgo ? ' <span class="muted ago">' + MS.fmtAgo(iso) + '</span>' : '';
    return '<time datetime="' + d.toISOString() + '" title="' + MS.utcTitle(iso) + '">' + MS.fmtTime(iso) + '</time>' + ago;
  };

  // ---- toasts (replace alert()) -----------------------------------------
  MS.toast = function (message, kind) {
    var box = document.getElementById('toastBox');
    if (!box) {
      box = document.createElement('div'); box.id = 'toastBox';
      box.setAttribute('role', 'status'); box.setAttribute('aria-live', 'polite');
      document.body.appendChild(box);
    }
    var t = document.createElement('div');
    t.className = 'toast toast-' + (kind || 'info');
    t.textContent = String(message);
    var close = document.createElement('button');
    close.type = 'button'; close.className = 'toast-close'; close.textContent = '×';
    close.setAttribute('aria-label', 'Dismiss');
    close.onclick = function () { t.remove(); };
    t.appendChild(close);
    box.appendChild(t);
    setTimeout(function () { t.remove(); }, kind === 'error' ? 9000 : 4500);
  };

  // ---- form dialog (replace prompt()) -----------------------------------
  // MS.form({title, fields:[{name,label,value,type:'text'|'textarea'|'select',options:[...]}], submit})
  // resolves to {name: value} or null when cancelled.
  MS.form = function (opts) {
    return new Promise(function (resolve) {
      var dlg = document.createElement('dialog'); dlg.className = 'ms-dialog';
      var form = document.createElement('form'); form.method = 'dialog';
      var h = document.createElement('h2'); h.textContent = opts.title || ''; form.appendChild(h);
      (opts.fields || []).forEach(function (f, i) {
        var label = document.createElement('label'); label.textContent = f.label || f.name;
        var el;
        if (f.type === 'textarea') { el = document.createElement('textarea'); el.rows = 3; }
        else if (f.type === 'select') {
          el = document.createElement('select');
          (f.options || []).forEach(function (o) {
            var opt = document.createElement('option');
            opt.value = typeof o === 'string' ? o : o.value;
            opt.textContent = typeof o === 'string' ? o : o.label;
            el.appendChild(opt);
          });
        } else { el = document.createElement('input'); el.type = 'text'; }
        el.name = f.name; el.value = f.value == null ? '' : f.value;
        if (f.placeholder) el.placeholder = f.placeholder;
        if (f.required) el.required = true;
        if (i === 0) el.autofocus = true;
        label.appendChild(el); form.appendChild(label);
      });
      var row = document.createElement('div'); row.className = 'ms-dialog-actions';
      var cancel = document.createElement('button'); cancel.type = 'button'; cancel.textContent = 'Cancel';
      var ok = document.createElement('button'); ok.type = 'submit'; ok.className = 'btn-primary'; ok.textContent = opts.submit || 'Save';
      row.appendChild(cancel); row.appendChild(ok); form.appendChild(row); dlg.appendChild(form);
      document.body.appendChild(dlg);
      var done = false;
      function finish(value) { if (done) return; done = true; dlg.close(); dlg.remove(); resolve(value); }
      cancel.onclick = function () { finish(null); };
      dlg.addEventListener('cancel', function (e) { e.preventDefault(); finish(null); });
      form.onsubmit = function (e) {
        e.preventDefault();
        var out = {};
        (opts.fields || []).forEach(function (f) { out[f.name] = form.elements.namedItem(f.name).value; });
        finish(out);
      };
      dlg.showModal();
    });
  };

  // ---- live ingestion status in the header (every page) -------------------
  var LABELS = {
    receiving: function (d) { return 'Receiving · last event ' + MS.fmtAgo(d.last_event_at) + (d.events_last_5m == null ? ' · 5 min count unavailable' : ' · ' + d.events_last_5m + ' in 5 min' + (d.events_last_5m_sampled_at ? ' (sampled)' : '')); },
    quiet: function (d) { return 'Collection service available · no events for ' + MS.fmtAgo(d.last_event_at).replace(' ago', ''); },
    listener_down: function (d) { return 'Collection service status overdue · last event ' + MS.fmtAgo(d.last_event_at); },
    no_data: function () { return 'No events received yet'; }
  };
  const DISPLAY_LABELS = {
    READY: 'Ready', RUNNING: 'Running', STOPPED: 'Stopped', UNKNOWN: 'Not confirmed',
    STALE: 'Update overdue', HEALTHY: 'Healthy', PASS: 'Passed', ERROR: 'Needs attention',
    FAILED: 'Failed', UNAVAILABLE: 'Unavailable', DEGRADED: 'Needs attention',
    VERIFIED: 'Verified', VERIFIED_ON_CREATE: 'Verified when saved', NO_SEGMENTS: 'No archives yet',
    NOT_CONFIGURED: 'Not set up', DISABLED: 'Disabled', ENABLED: 'Enabled',
    new: 'New', acknowledged: 'Acknowledged', investigating: 'Investigating',
    resolved: 'Resolved', closed: 'Closed', pending: 'Waiting', done: 'Complete',
    true_positive: 'True positive', false_positive: 'False positive', benign: 'Benign',
    duplicate: 'Duplicate', unknown: 'Unknown',
    skipped: 'Skipped', error: 'Error', critical: 'Critical', warning: 'Warning',
    notice: 'Notice', informational: 'Informational', debug: 'Debug',
    builtin: 'Built-in rule', threshold: 'Repeated activity', severity: 'Event severity', nxlog_severity: 'Windows event severity',
    web_shell: 'Web server activity', out_of_hours: 'Outside approved hours', match: 'Custom conditions',
    ssh_bruteforce: 'Repeated SSH sign-in failures', firewall_deny_burst: 'Repeated blocked connections',
    repeated_login_failures: 'Repeated sign-in failures', high_severity_event: 'High-severity event',
    nxlog_severity_event: 'Windows security event', web_server_shell: 'Web server launches a program',
    out_of_hours_shell: 'Shell outside approved hours', threat_intel_match: 'Known threat match',
    telemetry_silence: 'Expected logs not received', storage_default_partition: 'Events outside time partitions', security_4688: 'Windows process creation (4688)',
    sysmon_1: 'Sysmon process creation (1)', powershell_4104: 'PowerShell script activity (4104)',
    'host.name': 'Host', 'user.name': 'Account', 'process.parent.name': 'Started by',
    'process.name': 'Program', 'process.command_line': 'Command line', 'process.path': 'Program path',
    'process.parent.path': 'Starting program path', 'script.text': 'PowerShell script', 'source.ip': 'Source address',
    message: 'Message', waiting: 'Waiting for the first event', receiving: 'Receiving logs',
    silent: 'Expected logs are overdue', sqlite: 'SQLite', postgres: 'PostgreSQL',
    oauth2_sophos: 'Sophos Central', oauth2_client_credentials: 'OAuth2', api_key: 'API key',
    login: 'Signed in', login_failed: 'Sign-in failed', logout: 'Signed out', password_changed: 'Password changed',
    user_created: 'User added', user_deleted: 'User removed', user_updated: 'User updated',
    detection_config_changed: 'Detection settings changed', ai_config_changed: 'AI settings changed'
    ,ready:'Ready', buffering:'Waiting to be saved', complete:'Saved and checked', checking:'Checks running',
    connection_failed:'Connection needs attention', retrying:'Retry scheduled', processing:'Processing',
    restart_required:'Restart required', applied:'Running saved settings', rules:'Detection', ioc:'IOC checks', forward:'Forwarding'
    ,detection_workers:'Detection workers',spool_max_bytes:'Receive buffer limit',source_assignments:'Source owners',
    spool_directory:'Receive buffer location',batch_size:'Events per save batch',udp_buffer_kb:'UDP receive buffer',threads:'Receive threads',processes:'Receive processes',mode:'Processing mode'
  };
  // Analyst entity label tag (entity_labels): text first, importance as words.
  MS.entityTag = function (l) {
    if (!l || !l.label) return '';
    var e = function (v) { return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) { return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]; }); };
    var imp = String(l.criticality || 'medium');
    var title = l.label + ' · importance ' + imp + (l.owner ? ' · owner ' + l.owner : '');
    return '<span class="el-tag el-' + e(imp) + '" title="' + e(title) + '">' + e(l.label)
      + (imp === 'high' || imp === 'critical' ? ' <span class="el-imp">· ' + e(imp) + '</span>' : '<span class="sr-only"> (importance ' + e(imp) + ')</span>') + '</span>';
  };
  // Alert outcome (mirrors alert_workflow.OUTCOMES): required when resolving.
  MS.OUTCOMES = ['true_positive', 'false_positive', 'benign', 'duplicate', 'unknown'];
  MS.outcomeField = function (value) {
    var hints = {true_positive: 'real threat or policy breach', false_positive: 'the detection was wrong',
                 benign: 'correct detection, expected activity', duplicate: 'already handled in another alert',
                 unknown: 'could not be determined'};
    return {name: 'outcome', label: 'Outcome', type: 'select', required: true, value: value || '',
            options: [{value: '', label: 'Choose an outcome…'}].concat(MS.OUTCOMES.map(function (o) {
              return {value: o, label: MS.label(o) + ' — ' + hints[o]};
            }))};
  };
  MS.label = function (value) {
    var key = value == null ? '' : String(value);
    return Object.prototype.hasOwnProperty.call(DISPLAY_LABELS, key) ? DISPLAY_LABELS[key] : key;
  };
  // Strict CSP blocks inline handlers (onclick=...). Elements declare
  // data-action="name" with optional data-args (a JSON array, encode it with
  // MS.args) and data-action-self (only when the element itself is clicked).
  // Only actions a page registers can run, so injected markup cannot call
  // arbitrary functions. The element and event are appended to the arguments.
  MS.actions = Object.create(null);
  MS.registerActions = function (map) {
    Object.keys(map).forEach(function (name) { if (typeof map[name] === 'function') MS.actions[name] = map[name]; });
  };
  MS.args = function () {
    return JSON.stringify(Array.prototype.slice.call(arguments)).replace(/[&<>"']/g, function (c) {
      return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c];
    });
  };
  document.addEventListener('click', function (e) {
    var el = e.target && typeof e.target.closest === 'function' ? e.target.closest('[data-action]') : null;
    if (!el || typeof el.getAttribute !== 'function') return;
    if (el.hasAttribute('data-action-self') && e.target !== el) return;
    var fn = MS.actions[el.getAttribute('data-action')];
    if (!fn) return;
    var args;
    try { args = JSON.parse(el.getAttribute('data-args') || '[]'); } catch (err) { return; }
    if (!Array.isArray(args)) return;
    fn.apply(el, args.concat([el, e]));
  });
  // Alert importance differs from a source log's original syslog error level.
  MS.alertSeverity = function (value) { return value === 'error' ? 'High' : MS.label(value); };
  const SETTING_ERRORS = {
    'timezone must be an IANA timezone': 'Enter a supported time zone, for example Asia/Taipei.',
    'Configuration changed; reload before saving': 'Someone else changed these settings. Reload the saved settings, review your changes and save again.',
    'Configuration exceeds 256 KB': 'These settings are too large to save. Remove unused entries and try again (maximum 256 KB).',
    'Simulation exceeds 256 KB': 'This sample is too large to test. Use a smaller event.',
    'Only data-only match rules can be created': 'Add a custom detection rule using field conditions.',
    'Keep built-in rule entries; disable instead of deleting them': 'Built-in rules cannot be removed. Turn off any rule you do not need.',
    'Unsupported condition field/operator (use a listed field or field.<name>)': 'Choose a supported field and matching method. For a source field, use field. followed by its name.',
    'weekdays must contain Monday=0 through Sunday=6': 'Choose valid days of the week.',
    'telemetry_enabled must be boolean': 'Choose whether to warn when expected logs stop arriving.',
    'Start and end must differ (end is exclusive)': 'Start and end times must be different. Activity at the end time is outside the approved window.',
    'name and events_url are required': 'Enter a name and the events URL.',
    'OAuth2 schemes require a token URL and client ID': 'Enter the sign-in URL and the client ID.',
    'The Sophos scheme requires a Whoami URL': 'Enter the account discovery URL (Sophos Whoami).',
    'interval_seconds must be at least 15': 'Check for new logs every 15 seconds or more.',
    'administrator role required for this action': 'Only administrators can do this. Ask an administrator.',
    'analyst or administrator role required for this action': 'Read-only viewers cannot change this. Ask an analyst or administrator.'
  };
  MS.settingError = function (value) {
    var key = String(value || 'The request could not be completed. Try again.');
    return Object.prototype.hasOwnProperty.call(SETTING_ERRORS, key) ? SETTING_ERRORS[key] : key;
  };
  // ---- background requests -------------------------------------------------
  // Timed refreshes run inside MS.background(fn): requests started while fn
  // runs synchronously carry X-Background-Poll, so an open page never keeps an
  // idle session alive. User actions are unaffected.
  var bgDepth = 0, pageFetch = window.fetch && window.fetch.bind(window);
  if (pageFetch) window.fetch = function (input, init) {
    if (bgDepth > 0) {
      init = Object.assign({}, init || {});
      var headers = new Headers(init.headers || (typeof input !== 'string' && input.headers) || undefined);
      headers.set('X-Background-Poll', '1');
      init.headers = headers;
    }
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url, location.href);
    if (url.origin !== location.origin || !url.pathname.startsWith('/api/')) return pageFetch(input, init);
    if (MS.sessionEnded) return Promise.reject(sessionEndedError());
    return pageFetch(input, init).then(response => {
      if (response.status === 401) markSessionEnded();
      if (MS.sessionEnded) throw sessionEndedError();
      return response;
    });
  };
  MS.background = function (fn) { if (MS.sessionEnded) return; bgDepth++; try { return fn(); } finally { bgDepth--; } };

  // ---- uniform request recovery --------------------------------------------
  // MS.getJSON throws an Error with operator wording (.message) and the
  // technical reason (.detail). MS.failed paints one consistent "could not
  // load · Retry · technical detail" state, so a failed request never looks
  // like an empty or healthy result.
  function requestMessage(status, d) {
    var reason = d && d.error ? String(d.error) : '';
    if (status === 401) return 'Your session has ended. Sign in again to continue.';
    if (status === 403 && /csrf|origin/i.test(reason)) return 'This page is out of date. Reload it and try again.';
    if (status === 403) return Object.prototype.hasOwnProperty.call(SETTING_ERRORS, reason) ? SETTING_ERRORS[reason] : 'Your role does not allow this. Ask an administrator.';
    if (status === 404) return reason && reason !== 'not found' ? MS.settingError(reason) : 'This item no longer exists. Refresh the page.';
    if (status === 429) return 'Too many requests. Wait a moment and try again.';
    if (status === 504 && d && d.code === 'database_query_timeout') return reason;
    if (status >= 500) return 'The server could not complete the request. Try again; if it keeps failing, check System Health.';
    if (reason) return MS.settingError(reason);
    return status >= 200 && status < 300 ? 'The server sent an unexpected response.' : 'The request could not be completed. Try again.';
  }
  MS.getJSON = async function (url, opts) {
    var r, text = '', d = null;
    try { r = await fetch(url, opts); }
    catch (e) {
      if (e.status === 401) throw e;
      var offline = new Error('mini-SIEM could not be reached. Check your connection and try again.');
      offline.detail = String((e && e.message) || e); offline.status = 0; throw offline;
    }
    try { text = await r.text(); d = text ? JSON.parse(text) : null; } catch (e) { d = null; }
    if (r.ok && d !== null && !(d && typeof d === 'object' && !Array.isArray(d) && d.error)) return d;
    var err = new Error(requestMessage(r.status, d));
    err.status = r.status;
    err.detail = 'HTTP ' + r.status + ' ' + url.split('?')[0] + (d && d.error ? ' · ' + d.error : text ? ' · ' + text.slice(0, 300) : '');
    throw err;
  };
  function stateTarget(target) {
    var el = typeof target === 'string' ? document.getElementById(target) : target;
    if (!el) return null;
    if (el.tagName === 'TBODY') {   // keep tables valid: one full-width row
      var head = el.closest('table') && el.closest('table').querySelector('thead tr');
      var td = document.createElement('td'); td.colSpan = head ? head.children.length : 1;
      var tr = document.createElement('tr'); tr.appendChild(td); el.replaceChildren(tr);
      return td;
    }
    el.replaceChildren();
    return el;
  }
  MS.loading = function (target, what) {
    var el = stateTarget(target); if (!el) return;
    var s = document.createElement('span'); s.className = 'muted load-state';
    s.textContent = what ? 'Loading ' + what + '…' : 'Loading…';
    el.appendChild(s);
  };
  // MS.failed(target, error, retryFn, 'cloud connections')
  MS.failed = function (target, err, retry, what) {
    var el = stateTarget(target); if (!el) return;
    var box = document.createElement('div'); box.className = 'load-failed'; box.setAttribute('role', 'alert');
    var msg = document.createElement('span');
    msg.textContent = (what ? 'Could not load ' + what + '. ' : '') + ((err && err.message) || 'The request failed.');
    box.appendChild(msg);
    if (err && err.status === 401) {
      var a = document.createElement('a'); a.href = '/login?next=' + encodeURIComponent(location.pathname); a.textContent = 'Sign in';
      box.appendChild(a);
    } else if (retry) {
      var b = document.createElement('button'); b.type = 'button'; b.className = 'load-retry'; b.textContent = 'Retry';
      b.onclick = function () { MS.loading(target, what); retry(); };
      box.appendChild(b);
    }
    if (err && err.detail) {
      var det = document.createElement('details'), sum = document.createElement('summary'), pre = document.createElement('code');
      sum.textContent = 'Technical detail'; pre.textContent = err.detail;
      det.appendChild(sum); det.appendChild(pre); box.appendChild(det);
    }
    el.appendChild(box);
  };
  MS.ingest = null;
  async function pollIngest() {
    var el = document.getElementById('ingestStatus');
    if (!el || MS.sessionEnded) return;
    try {
      var r = await fetch('/api/ingest-status', { headers: { 'X-Background-Poll': '1' } });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      var d = await r.json();
      MS.ingest = d;
      el.dataset.state = d.state;
      el.querySelector('.txt').textContent = d.state === 'processing_unknown'
        ? 'Processing status not confirmed — open Log sources'
        : d.state === 'processing_delayed'
        ? 'Processing needs attention — open Log sources'
        : d.state === 'buffering'
        ? Number(d.receive_buffer.queued).toLocaleString() + ' received logs waiting to be saved — open System Health'
        : (LABELS[d.state] || function () { return 'Log collection status not confirmed'; })(d);
      el.title = 'Collection service: ' + MS.label(d.listener) + (d.last_event_at ? ' · last event ' + MS.fmtTime(d.last_event_at) + ' (' + MS.utcTitle(d.last_event_at) + ')' : '') + ' · open Log sources';
      document.dispatchEvent(new CustomEvent('ms:ingest', { detail: d }));
    } catch (e) {
      el.dataset.state = 'unknown';
      el.querySelector('.txt').textContent = MS.sessionEnded ? 'Session ended — sign in again' : 'Log collection status unavailable — open System Health';
    }
  }

  // ---- background-tab awareness --------------------------------------------
  // Full polling pauses in a hidden tab; this light check (once a minute)
  // still counts new high/critical alerts in the tab title and, if the user
  // opted in, raises one desktop notification. Signed-in pages only.
  var HIGH_SEVERITIES = 'critical,alert,emergency,error';
  var BG = { headers: { 'X-Background-Poll': '1' } };
  var baseTitle = document.title, baselineId = null, notifiedCount = 0;
  function notifyOn() { try { return localStorage.getItem('mini-siem-notify') === 'on'; } catch (e) { return false; } }
  function setNotify(on) { try { localStorage.setItem('mini-siem-notify', on ? 'on' : 'off'); } catch (e) {} paintNotify(); }
  function paintNotify() {
    var b = document.getElementById('notifyToggle');
    if (!b || !('Notification' in window)) return;
    var on = notifyOn() && Notification.permission === 'granted';
    b.hidden = false;
    b.textContent = on ? '🔔 Notify: on' : '🔕 Notify: off';
    b.setAttribute('aria-pressed', on ? 'true' : 'false');
    b.title = on ? 'Desktop notification for new high/critical alerts while this tab is in the background'
                 : 'Turn on desktop notifications for new high/critical alerts';
  }
  async function resetBaseline() {
    if (MS.sessionEnded) return;
    try {
      var r = await fetch('/api/alerts?limit=1', BG);
      if (r.ok) { var d = await r.json(); baselineId = d.length ? d[0].id : 0; }
    } catch (e) { /* keep the previous baseline */ }
    notifiedCount = 0;
  }
  async function checkHiddenTab() {
    if (MS.sessionEnded || !document.hidden || baselineId === null) return;
    try {
      var r = await fetch('/api/alerts?after_id=' + baselineId + '&severity=' + HIGH_SEVERITIES + '&limit=100', BG);
      if (!r.ok) return;
      var fresh = await r.json();
      document.title = fresh.length ? '(' + fresh.length + (fresh.length >= 100 ? '+' : '') + ') ' + baseTitle : baseTitle;
      if (fresh.length > notifiedCount && notifyOn() && 'Notification' in window && Notification.permission === 'granted') {
        var newest = fresh[0];
        var n = new Notification(fresh.length + ' new high/critical alert' + (fresh.length > 1 ? 's' : ''), {
          body: MS.label(newest.rule_name) + (newest.source_ip ? ' · ' + newest.source_ip : ''), tag: 'mini-siem-alerts' });
        n.onclick = function () { window.focus(); window.location.href = '/security-alerts'; n.close(); };
      }
      notifiedCount = fresh.length;
    } catch (e) { /* next check retries */ }
  }

  // ---- keyboard: "/" focuses the page's search box ------------------------
  // Text entry only: a focused checkbox/radio/button must not swallow shortcuts.
  var NON_TEXT_INPUTS = { checkbox: 1, radio: 1, button: 1, submit: 1, reset: 1, range: 1, color: 1, file: 1 };
  function typing(t) {
    if (!t) return false;
    if (t.isContentEditable || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT') return true;
    return t.tagName === 'INPUT' && !NON_TEXT_INPUTS[(t.type || 'text').toLowerCase()];
  }
  MS.isTyping = typing;
  document.addEventListener('keydown', function (e) {
    if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey && !typing(e.target)) {
      var box = document.querySelector('[data-hotkey="search"]');
      if (box) { e.preventDefault(); box.focus(); box.select && box.select(); }
    }
  });

  let reviewNoticeId = null, reviewPollBusy = false;
  async function pollReviewNotices() {
    if (MS.sessionEnded || reviewPollBusy) return;
    reviewPollBusy = true;
    try {
      const response = await fetch('/api/alert-review-notices', BG);
      if (!response.ok) return;
      const rows = await response.json();
      const fresh = reviewNoticeId === null ? [] : rows.filter(row => row.id > reviewNoticeId);
      reviewNoticeId = Math.max(reviewNoticeId || 0, ...rows.map(row => row.id));
      if (!fresh.length) return;
      const latest = fresh[0];
      const message = 'Alert #' + latest.alert_id + ' has new high-risk evidence to review.';
      if (document.hidden && notifyOn() && 'Notification' in window && Notification.permission === 'granted') {
        const notice = new Notification(message, {tag: 'mini-siem-evidence'});
        notice.onclick = () => {
          window.focus();
          window.location.href = '/security-alerts?id=' + encodeURIComponent(latest.alert_id);
          notice.close();
        };
      } else {
        MS.toast(message, 'warning');
      }
    } catch (error) { /* The next poll can retry. */ }
    finally { reviewPollBusy = false; }
  }

  document.addEventListener('DOMContentLoaded', function () {
    pollIngest();
    setInterval(function () { if (!document.hidden) pollIngest(); }, 15000);
    if (document.getElementById('ingestStatus')) {           // signed-in shell only
      pollReviewNotices();
      setInterval(pollReviewNotices, 15000);
      resetBaseline();
      setInterval(checkHiddenTab, 60000);
      document.addEventListener('visibilitychange', function () {
        if (document.hidden) { resetBaseline(); }             // count only what arrives while away
        else { document.title = baseTitle; notifiedCount = 0; }
      });
      paintNotify();
      var nb = document.getElementById('notifyToggle');
      if (nb) nb.addEventListener('click', async function () {
        if (notifyOn() && Notification.permission === 'granted') { setNotify(false); return; }
        var perm = Notification.permission === 'default' ? await Notification.requestPermission() : Notification.permission;
        if (perm === 'granted') { setNotify(true); MS.toast('Desktop notifications on for new high/critical alerts while this tab is in the background.', 'success'); }
        else { setNotify(false); MS.toast('Notifications are blocked for this site. Allow them in your browser settings to use this.', 'error'); }
      });
    }
    document.addEventListener('visibilitychange', function () { if (!document.hidden) pollIngest(); });
  });
}());
