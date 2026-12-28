(() => {
  const find = document.getElementById('iocExplorer');
  const result = document.getElementById('iocExplorerResult');
  const policy = document.getElementById('iocPolicy');
  const suppression = document.getElementById('iocSuppression');
  let selected = null, sequence = 0, query = null;
  const text = (tag, value) => {
    const node = document.createElement(tag);
    node.textContent = value;
    return node;
  };
  const send = (url, method, body) => MS.getJSON(url, {
    method, headers: {'Content-Type': 'application/json'},
    ...(body === undefined ? {} : {body: JSON.stringify(body)})
  });
  async function explore(before) {
    const current = ++sequence;
    if (suppression) suppression.hidden = true;
    selected = null;
    const params = new URLSearchParams(query);
    if (before) params.set('before', before);
    result.textContent = 'Loading indicator…';
    try {
      const data = await MS.getJSON('/api/iocs/explore?' + params);
      if (sequence !== current) return;
      const item = data.indicator;
      selected = item.id;
      const quality = item.quality;
      result.replaceChildren(text('h3', item.value));
      result.append(text('p', [item.value_norm, item.source, item.severity,
        item.enabled ? 'Enabled' : 'Disabled', quality.tlp,
        'Confidence ' + (quality.confidence ?? 'Unknown') + ' · ' + quality.provenance].filter(Boolean).join(' · ')));
      if (item.suppression_active) {
        result.append(text('p', 'Suppressed alerts · ' + item.suppression.reason + ' · ' +
          (item.suppression.expires_at ? MS.fmtTime(item.suppression.expires_at) : 'Until restored')));
      }
      if (quality.expires_at) result.append(text('p', 'Indicator expires ' + MS.fmtTime(quality.expires_at)));
      for (const [name, value] of Object.entries(quality.enrichment || {})) {
        result.append(text('p', MS.label(name) + ' · ' + value));
      }
      result.append(text('h4', 'Matches in this page'));
      if (data.matches.length) {
        const exportLink = text('a', 'Download this page as CSV');
        exportLink.href = '/api/iocs/explore.csv?' + params;
        result.append(exportLink);
      }
      if (!data.matches.length) result.append(text('p', 'No matches in this window.'));
      for (const match of data.matches) {
        const evidence = match.evidence;
        const p = text('p', MS.fmtTime(match.matched_at) + ' · ' +
          (evidence ? MS.label(evidence.decision) + ' · ' + evidence.matched_fields.join(', ') : 'Historical match · field and alert association unavailable'));
        if (match.log_id) {
          const log = text('a', ' View log #' + match.log_id);
          log.href = '/?ids=' + encodeURIComponent(match.log_id);
          p.append(log);
        }
        if (evidence?.alert_id) {
          const alert = text('a', ' View alert #' + evidence.alert_id);
          alert.href = '/security-alerts?id=' + encodeURIComponent(evidence.alert_id);
          p.append(alert);
        }
        result.append(p);
      }
      if (data.next_before) {
        const next = text('button', 'Check older matches');
        next.onclick = () => explore(data.next_before);
        result.append(next);
      }
      if (suppression) suppression.hidden = false;
    } catch (error) {
      if (sequence === current) result.textContent = error.message;
    }
  }
  find.onsubmit = event => {
    event.preventDefault();
    query = new FormData(find);
    explore();
  };
  if (policy) {
    const status = document.getElementById('iocPolicyStatus');
    const submit = policy.querySelector('button');
    MS.getJSON('/api/iocs/policy').then(settings => {
      for (const [key, value] of Object.entries(settings)) {
        if (key === 'enabled') policy.elements[key].checked = value;
        else policy.elements[key].value = value ?? '';
      }
      submit.disabled = false;
    }).catch(error => status.textContent = error.message);
    policy.onsubmit = async event => {
      event.preventDefault();
      submit.disabled = true;
      const fields = policy.elements;
      const value = fields.minimum_confidence.value;
      try {
        await send('/api/iocs/policy', 'PUT', {
          enabled: fields.enabled.checked, minimum_severity: fields.minimum_severity.value,
          minimum_confidence: value === '' ? null : Number(value), unknown: fields.unknown.value
        });
        status.textContent = 'Alert policy saved.';
      } catch (error) { status.textContent = error.message; }
      finally { submit.disabled = false; }
    };
    const change = async (method, body) => {
      if (selected === null) return;
      const id = selected;
      const status = document.getElementById('iocSuppressionStatus');
      try {
        await send('/api/iocs/' + id + '/suppression', method, body);
        status.textContent = 'Suppression updated.';
        if (selected === id) explore();
      } catch (error) { status.textContent = error.message; }
    };
    suppression.onsubmit = event => {
      event.preventDefault();
      const data = new FormData(suppression);
      change('PUT', {reason: data.get('reason'), note: data.get('note'),
        hours: data.get('hours') ? Number(data.get('hours')) : null});
    };
    document.getElementById('iocRestore').onclick = () => change('DELETE');
  }

  // --- EH-SIEM Threat Intel Overview / Suppressions / Multi-filter Explorer ---
  async function loadOverview() {
    const supEl = document.getElementById('stSuppressed');
    const m7El = document.getElementById('stMatches7d');
    const feedEl = document.getElementById('stFeeds');
    const polEl = document.getElementById('ovPolicyText');
    if (!supEl && !m7El && !polEl) return;
    try {
      const d = await MS.getJSON('/api/ioc-overview');
      if (supEl) supEl.textContent = d.active_suppressions;
      if (m7El) m7El.textContent = d.matches_7d;
      if (feedEl) feedEl.textContent = `${d.enabled_feed_count} / ${d.feed_count}`;
      if (polEl && d.policy) {
        const p = d.policy;
        polEl.textContent = [
          p.enabled ? 'Enabled' : 'Disabled',
          `min severity: ${p.minimum_severity}`,
          `min confidence: ${p.minimum_confidence ?? 'Disabled'}`,
          `unknown: ${p.unknown}`
        ].join(' · ');
      }
    } catch (err) {
      if (polEl) polEl.textContent = err.message;
    }
  }

  async function loadSuppressions() {
    const box = document.getElementById('iocSuppressionsList');
    if (!box) return;
    try {
      const d = await MS.getJSON('/api/ioc-suppressions');
      const rows = d.suppressions || [];
      if (!rows.length) {
        box.replaceChildren(text('p', 'No active suppressions.'));
        return;
      }
      const isAdmin = document.body.dataset.role === 'admin';
      const table = document.createElement('table');
      const head = document.createElement('tr');
      ['Type', 'Indicator', 'Source', 'Reason', 'Note', 'Expires', ''].forEach(h => head.append(text('th', h)));
      const thead = document.createElement('thead'); thead.append(head); table.append(thead);
      const body = document.createElement('tbody');
      rows.forEach(r => {
        const tr = document.createElement('tr');
        tr.append(
          text('td', r.ioc_type),
          text('td', r.value),
          text('td', r.source || '—'),
          text('td', r.reason || '—'),
          text('td', r.note || '—'),
          text('td', r.expires_at ? MS.fmtTime(r.expires_at) : 'Until restored')
        );
        const actions = document.createElement('td');
        if (isAdmin) {
          const btn = text('button', 'Restore');
          btn.type = 'button'; btn.className = 'secondary small';
          btn.onclick = async () => {
            btn.disabled = true;
            try {
              await send('/api/iocs/' + r.ioc_id + '/suppression', 'DELETE');
              loadSuppressions(); loadOverview();
            } catch (err) { MS.toast(err.message, 'error'); btn.disabled = false; }
          };
          actions.append(btn);
        }
        tr.append(actions);
        body.append(tr);
      });
      table.append(body);
      box.replaceChildren(table);
    } catch (err) {
      box.replaceChildren(text('p', err.message));
    }
  }

  const multiForm = document.getElementById('iocMultiSearch');
  if (multiForm) {
    const resBox = document.getElementById('iocMultiSearchResult');
    const pagerBox = document.getElementById('iocMultiSearchPager');
    let multiQuery = null;
    async function runMultiSearch(before) {
      const params = new URLSearchParams(multiQuery || new FormData(multiForm));
      if (before) params.set('before', before);
      resBox.replaceChildren(text('p', 'Searching…'));
      pagerBox.replaceChildren();
      try {
        const d = await MS.getJSON('/api/ioc-search?' + params);
        const rows = d.rows || [];
        if (!rows.length) {
          resBox.replaceChildren(text('p', 'No stored indicator found. Absence here does not establish provider absence.'));
          return;
        }
        const table = document.createElement('table');
        const head = document.createElement('tr');
        ['Type', 'Value', 'Source', 'Severity', 'Status', 'Match', ''].forEach(h => head.append(text('th', h)));
        const thead = document.createElement('thead'); thead.append(head); table.append(thead);
        const body = document.createElement('tbody');
        rows.forEach(r => {
          const tr = document.createElement('tr');
          const statusTxt = (r.enabled ? 'Active' : 'Disabled') + (r.suppression_active ? ' · Suppressed' : '');
          tr.append(
            text('td', r.ioc_type),
            text('td', r.value),
            text('td', r.source || '—'),
            text('td', r.severity || '—'),
            text('td', statusTxt),
            text('td', params.get('q') ? (r.search_exact ? 'Exact' : 'Partial') : '—')
          );
          const actTd = document.createElement('td');
          const inspect = text('button', 'Inspect');
          inspect.type = 'button'; inspect.className = 'secondary small';
          inspect.onclick = () => {
            find.elements.type.value = r.ioc_type;
            find.elements.value.value = r.value;
            query = new FormData(find);
            explore();
            find.scrollIntoView({behavior: 'smooth', block: 'center'});
          };
          actTd.append(inspect);
          tr.append(actTd);
          body.append(tr);
        });
        table.append(body);
        resBox.replaceChildren(table);
        if (d.next_before) {
          const nextBtn = text('button', 'Next 50');
          nextBtn.type = 'button'; nextBtn.className = 'secondary';
          nextBtn.onclick = () => runMultiSearch(d.next_before);
          pagerBox.append(nextBtn);
        }
      } catch (err) {
        resBox.replaceChildren(text('p', err.message));
      }
    }
    multiForm.onsubmit = event => {
      event.preventDefault();
      multiQuery = new FormData(multiForm);
      runMultiSearch();
    };
  }

  loadOverview();
  loadSuppressions();
})();
