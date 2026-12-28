(function () {
  'use strict';

  const panel = document.getElementById('iocReputationPanel');
  if (!panel) return;

  const form = document.getElementById('iocRepForm');
  const input = document.getElementById('iocRepInput');
  const typeSel = document.getElementById('iocRepType');
  const confirmBox = document.getElementById('iocRepConfirm');
  const providerChecks = document.getElementById('iocRepProviderChecks');
  const resultEl = document.getElementById('iocRepResult');
  const statusEl = document.getElementById('iocRepStatus');
  const cfgList = document.getElementById('iocRepCfgList');
  const historyBody = document.getElementById('iocRepHistoryBody');
  const isAdmin = panel.dataset.admin === '1';

  let providers = [];

  function esc(v) {
    return String(v == null ? '' : v)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function badgeColor(verdict) {
    if (verdict === 'malicious') return 'background:#b91c1c;color:#fff;';
    if (verdict === 'suspicious') return 'background:#b45309;color:#fff;';
    if (verdict === 'clean') return 'background:#15803d;color:#fff;';
    return 'background:#475569;color:#fff;';
  }

  async function apiJson(url, opts) {
    const r = await fetch(url, opts);
    const data = await r.json().catch(() => ({}));
    if (!r.ok) {
      throw new Error(data.error || ('HTTP ' + r.status));
    }
    return data;
  }

  function renderProviderChecks() {
    if (!providerChecks) return;
    if (!providers.length) {
      providerChecks.innerHTML = '<span class="muted">No providers available.</span>';
      return;
    }
    providerChecks.innerHTML = providers.map((p) => {
      const ready = p.enabled && p.has_key;
      const checked = ready ? 'checked' : '';
      const disabled = ready ? '' : 'disabled';
      const note = !p.has_key ? 'no key' : (!p.enabled ? 'disabled' : p.supported_types.join('/'));
      return '<label style="display:inline-flex;align-items:center;gap:4px;margin-right:12px;">' +
        '<input type="checkbox" name="provider" value="' + esc(p.id) + '" ' + checked + ' ' + disabled + '> ' +
        '<span>' + esc(p.label) + ' <small class="muted">(' + esc(note) + ')</small></span>' +
        '</label>';
    }).join('');
  }

  function renderAdminConfig() {
    if (!isAdmin || !cfgList) return;
    cfgList.innerHTML = providers.map((p) => {
      const originRow = p.requires_origin
        ? '<label>Origin URL <input type="text" data-field="origin" value="' + esc(p.origin || '') + '" placeholder="https://misp.internal" style="min-width:220px;"></label>'
        : '';
      const keyState = p.has_key ? 'Key saved' : 'No key';
      return '<div class="rep-cfg-row" data-provider="' + esc(p.id) + '" style="border:1px solid var(--border,#cbd5e1);border-radius:6px;padding:10px;margin-bottom:8px;">' +
        '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:6px;">' +
          '<strong>' + esc(p.label) + '</strong>' +
          '<span class="muted">' + esc(keyState) + ' · ' + (p.is_public ? 'public' : 'private/self-hosted') + '</span>' +
        '</div>' +
        '<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:end;">' +
          '<label style="display:inline-flex;align-items:center;gap:4px;"><input type="checkbox" data-field="enabled" ' + (p.enabled ? 'checked' : '') + '> Enabled</label>' +
          originRow +
          '<label>API key <input type="password" data-field="api_key" autocomplete="off" placeholder="' + (p.has_key ? 'Leave blank to keep' : 'Paste API key') + '" style="min-width:200px;"></label>' +
          '<label>Cache (s) <input type="number" data-field="cache_seconds" min="0" max="3600" value="' + esc(p.cache_seconds) + '" style="width:80px;"></label>' +
          '<label>Max/min <input type="number" data-field="max_per_min" min="1" max="120" value="' + esc(p.max_per_min) + '" style="width:70px;"></label>' +
          '<label>Max/day <input type="number" data-field="max_per_day" min="1" max="50000" value="' + esc(p.max_per_day) + '" style="width:80px;"></label>' +
          '<button type="button" data-action="save-provider">Save</button>' +
          (p.has_key ? '<button type="button" data-action="clear-key">Clear key</button>' : '') +
        '</div>' +
        '<div class="status-line" data-role="cfg-status" aria-live="polite"></div>' +
      '</div>';
    }).join('');

    cfgList.querySelectorAll('.rep-cfg-row').forEach((row) => {
      const pid = row.dataset.provider;
      const st = row.querySelector('[data-role="cfg-status"]');
      const saveBtn = row.querySelector('[data-action="save-provider"]');
      const clearBtn = row.querySelector('[data-action="clear-key"]');

      if (saveBtn) {
        saveBtn.addEventListener('click', async () => {
          st.textContent = 'Saving…';
          st.className = 'status-line';
          const payload = {
            enabled: row.querySelector('[data-field="enabled"]').checked,
            cache_seconds: parseInt(row.querySelector('[data-field="cache_seconds"]').value, 10) || 0,
            max_per_min: parseInt(row.querySelector('[data-field="max_per_min"]').value, 10) || 1,
            max_per_day: parseInt(row.querySelector('[data-field="max_per_day"]').value, 10) || 1,
          };
          const originEl = row.querySelector('[data-field="origin"]');
          if (originEl) payload.origin = originEl.value.trim();
          const keyEl = row.querySelector('[data-field="api_key"]');
          if (keyEl && keyEl.value.trim()) payload.api_key = keyEl.value.trim();
          try {
            await apiJson('/api/ioc-reputation/providers/' + encodeURIComponent(pid), {
              method: 'PUT',
              headers: {'Content-Type': 'application/json'},
              body: JSON.stringify(payload),
            });
            if (keyEl) keyEl.value = '';
            st.textContent = 'Saved.';
            await loadProviders();
          } catch (err) {
            st.textContent = err.message;
            st.className = 'status-line err';
          }
        });
      }

      if (clearBtn) {
        clearBtn.addEventListener('click', async () => {
          st.textContent = 'Clearing key…';
          st.className = 'status-line';
          try {
            await apiJson('/api/ioc-reputation/providers/' + encodeURIComponent(pid), {
              method: 'PUT',
              headers: {'Content-Type': 'application/json'},
              body: JSON.stringify({clear_key: true, enabled: false}),
            });
            st.textContent = 'Key cleared and provider disabled.';
            await loadProviders();
          } catch (err) {
            st.textContent = err.message;
            st.className = 'status-line err';
          }
        });
      }
    });
  }

  function renderResults(data) {
    if (!resultEl) return;
    if (!data || !Array.isArray(data.results)) {
      resultEl.innerHTML = '';
      return;
    }
    const cards = data.results.map((r) => {
      if (!r.ok) {
        return '<div style="border:1px solid var(--border,#cbd5e1);border-radius:6px;padding:8px 10px;">' +
          '<strong>' + esc(r.label || r.provider) + '</strong> ' +
          '<span style="font-size:12px;padding:1px 6px;border-radius:999px;background:#64748b;color:#fff;">error</span>' +
          '<div class="muted" style="margin-top:4px;">' + esc(r.error || 'Lookup failed') + '</div>' +
        '</div>';
      }
      const verdict = r.verdict || 'unknown';
      const cachedTag = r.cached ? ' <small class="muted">(cached)</small>' : '';
      return '<div style="border:1px solid var(--border,#cbd5e1);border-radius:6px;padding:8px 10px;">' +
        '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
          '<strong>' + esc(r.label || r.provider) + '</strong>' +
          '<span style="font-size:12px;padding:1px 8px;border-radius:999px;' + badgeColor(verdict) + '">' + esc(verdict) + '</span>' +
          cachedTag +
        '</div>' +
        '<div style="margin-top:4px;">' + esc(r.summary || '') + '</div>' +
      '</div>';
    }).join('');
    resultEl.innerHTML = '<div style="margin-top:8px;">' +
      '<div class="muted" style="margin-bottom:6px;">Result for <code>' + esc(data.type) + '</code>: <code>' + esc(data.indicator) + '</code></div>' +
      '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px;">' + cards + '</div>' +
    '</div>';
  }

  function renderHistory(rows) {
    if (!historyBody) return;
    if (!rows || !rows.length) {
      historyBody.innerHTML = '<tr><td colspan="4" class="muted">No reputation lookups yet.</td></tr>';
      return;
    }
    historyBody.innerHTML = rows.slice(0, 20).map((row) => {
      const summary = (row.results || []).map((r) => {
        const tag = r.ok ? (r.verdict || 'ok') : 'err';
        return esc(r.label || r.provider) + ': ' + esc(tag) + (r.summary ? ' (' + esc(r.summary) + ')' : '');
      }).join(' · ');
      return '<tr>' +
        '<td>' + esc((row.ts || '').replace('T', ' ').replace('+00:00', 'Z')) + '</td>' +
        '<td><code>' + esc(row.type || '') + '</code></td>' +
        '<td><a href="#" class="rep-refill" data-value="' + esc(row.indicator || '') + '">' + esc(row.indicator || '') + '</a></td>' +
        '<td>' + summary + '</td>' +
      '</tr>';
    }).join('');
    historyBody.querySelectorAll('.rep-refill').forEach((a) => {
      a.addEventListener('click', (e) => {
        e.preventDefault();
        if (input) input.value = a.dataset.value || '';
        if (typeSel) typeSel.value = 'auto';
        if (input) input.focus();
      });
    });
  }

  async function loadProviders() {
    try {
      const data = await apiJson('/api/ioc-reputation/providers');
      providers = data.providers || [];
      renderProviderChecks();
      renderAdminConfig();
    } catch (err) {
      if (statusEl) {
        statusEl.textContent = 'Could not load reputation providers: ' + err.message;
        statusEl.className = 'status-line err';
      }
    }
  }

  async function loadHistory() {
    try {
      const data = await apiJson('/api/ioc-reputation/history');
      renderHistory(data.rows || []);
    } catch (_err) {
      // keep silent if history fails to load
    }
  }

  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (!input) return;
      const indicator = input.value.trim();
      if (!indicator) return;
      const selected = Array.from(form.querySelectorAll('input[name="provider"]:checked')).map((el) => el.value);
      if (!selected.length) {
        statusEl.textContent = 'Enable and configure at least one provider first.';
        statusEl.className = 'status-line err';
        return;
      }
      statusEl.textContent = 'Checking external reputation…';
      statusEl.className = 'status-line';
      try {
        const data = await apiJson('/api/ioc-reputation/lookup', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({
            indicator,
            indicator_type: typeSel ? typeSel.value : 'auto',
            providers: selected,
            public_confirm: confirmBox ? confirmBox.checked : false,
          }),
        });
        statusEl.textContent = '';
        renderResults(data);
        loadHistory();
      } catch (err) {
        statusEl.textContent = err.message;
        statusEl.className = 'status-line err';
      }
    });
  }

  loadProviders();
  loadHistory();
})();
