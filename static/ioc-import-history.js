(function () {
  'use strict';
  const box = document.getElementById('iocImportHistoryBody');
  const sumEl = document.getElementById('iocImportHistorySummary');
  const refreshBtn = document.getElementById('iocImportHistoryRefresh');
  if (!box) return;

  function esc(v) {
    return String(v == null ? '' : v)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function statusBadge(cat, text) {
    const bg = cat === 'error' ? '#b91c1c' : (cat === 'ok' ? '#15803d' : '#64748b');
    return '<span style="font-size:12px;padding:1px 7px;border-radius:999px;background:' + bg + ';color:#fff;">' + esc(text) + '</span>';
  }

  async function load() {
    try {
      const r = await fetch('/api/ioc-import-history');
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status));
      const s = data.summary || {};
      if (sumEl) {
        sumEl.textContent = (s.total_feeds || 0) + ' feeds · ' +
          (s.enabled_feeds || 0) + ' enabled · ' +
          (s.error_feeds || 0) + ' errors · ' +
          (s.never_fetched || 0) + ' never fetched · ' +
          (s.total_last_added || 0) + ' added in last runs';
      }
      const rows = data.rows || [];
      if (!rows.length) {
        box.innerHTML = '<tr><td colspan="6" class="muted">No IOC feeds configured yet.</td></tr>';
        return;
      }
      box.innerHTML = rows.map((f) => {
        const ts = f.last_fetch_at ? esc(f.last_fetch_at.replace('T', ' ').replace('+00:00', 'Z')) : '<span class="muted">—</span>';
        const cadence = f.refresh_hours > 0 ? (f.refresh_hours + 'h') : 'manual';
        return '<tr>' +
          '<td><strong>' + esc(f.name) + '</strong>' + (f.enabled ? '' : ' <small class="muted">(disabled)</small>') + '</td>' +
          '<td>' + statusBadge(f.status_category, f.last_status || f.status_category) + '</td>' +
          '<td>' + esc(f.last_added) + '</td>' +
          '<td>' + ts + '</td>' +
          '<td>' + esc(cadence) + '</td>' +
          '<td class="muted" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' + esc(f.url || '') + '</td>' +
        '</tr>';
      }).join('');
    } catch (err) {
      box.innerHTML = '<tr><td colspan="6" class="err">' + esc(err.message) + '</td></tr>';
    }
  }

  if (refreshBtn) refreshBtn.addEventListener('click', load);
  load();
})();
