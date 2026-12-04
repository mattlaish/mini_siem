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
})();
