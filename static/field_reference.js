// Field reference popover for Log Search (field_reference.py).
// One shared, server-rendered panel; this script only toggles attributes,
// classes and position. Triggers are created by Log Search with
// MS.fieldRef.trigger(field, value, fields) and handled by event delegation,
// because detail rows are inserted after page load.
(() => {
  'use strict';
  const panel = document.getElementById('field-reference');
  if (!panel) return;
  const PAD = 8, GAP = 4, GRACE_MS = 160;
  const tables = Array.from(panel.querySelectorAll('.field-ref-table'));
  const miss = panel.querySelector('.field-ref-miss');
  const list = v => (v || '').split(',').filter(Boolean);
  const windowsFields = list(panel.dataset.windowsFields);
  const fortigateFields = list(panel.dataset.fortigateFields);
  const byField = new Map();
  tables.forEach(t => list(t.dataset.fields).forEach(f => {
    if (!byField.has(f)) byField.set(f, []);
    byField.get(f).push(t);
  }));
  // Mirrors field_reference.canonical(): trimmed, lower-case, hex without leading zeros.
  function canonical(value) {
    const text = String(value == null ? '' : value).trim().toLowerCase();
    const m = /^0x([0-9a-f]+)$/.exec(text);
    return m ? '0x' + BigInt('0x' + m[1]).toString(16) : text;
  }
  function contextOk(table, value, fields) {
    const has = names => names.some(n => fields[n] != null && String(fields[n]).trim() !== '');
    switch (table.dataset.context) {
      case 'windows': return has(windowsFields);
      case 'fortigate': return has(fortigateFields);
      case 'numeric': return /^\d+$/.test(String(value).trim());
      default: return true;
    }
  }
  // The table explaining this field in this event, or null. A table naming
  // this event's ID wins over a general one for the same field.
  function tableFor(field, value, fields) {
    const eventId = canonical(fields.eventid ?? fields.event_id ?? fields['event.id'] ?? '');
    const candidates = (byField.get(field) || []).filter(t => contextOk(t, value, fields));
    const specific = candidates.find(t => list(t.dataset.events).includes(eventId));
    return specific || candidates.find(t => !t.dataset.events) || null;
  }

  let active = null, timer = null, overPanel = false, openedAt = 0, refocusing = false;
  // Scrolls this soon after opening come from the opening itself (focusing an
  // off-screen trigger scrolls it into view): follow them instead of closing.
  const SETTLE_MS = 250;
  const popoverApi = typeof panel.showPopover === 'function';
  const isOpen = () => !panel.hidden;

  function cancelClose() { clearTimeout(timer); timer = null; }
  function closeSoon() { cancelClose(); timer = setTimeout(close, GRACE_MS); }

  function open(trigger) {
    cancelClose();
    if (active && active !== trigger) active.setAttribute('aria-expanded', 'false');
    active = trigger;
    const ref = trigger.dataset.ref, value = canonical(trigger.dataset.value);
    let current = null;
    tables.forEach(t => {
      const show = t.dataset.ref === ref;
      t.hidden = !show;
      t.querySelectorAll('tr[data-value]').forEach(row => {
        const hit = show && row.dataset.value === value;
        row.classList.toggle('field-ref-current', hit);
        if (hit) { row.setAttribute('aria-current', 'true'); current = row; } else row.removeAttribute('aria-current');
      });
    });
    miss.hidden = !!current;
    panel.hidden = false;
    if (popoverApi && !panel.matches(':popover-open')) panel.showPopover();
    trigger.setAttribute('aria-expanded', 'true');
    openedAt = performance.now();
    place();
    // Bring the highlighted row into view inside the panel only (scrollIntoView
    // would also scroll the page, which closes the panel).
    if (current) {
      const top = current.offsetTop - panel.clientHeight / 2 + current.offsetHeight / 2;
      panel.scrollTop = Math.max(0, top);
    } else panel.scrollTop = 0;
  }

  function close() {
    cancelClose();
    if (active) active.setAttribute('aria-expanded', 'false');
    active = null;
    if (popoverApi && panel.matches(':popover-open')) panel.hidePopover();
    panel.hidden = true;
  }

  function place() {
    if (!active) return;
    panel.style.maxHeight = '';
    const r = active.getBoundingClientRect();
    let p = panel.getBoundingClientRect();
    const below = window.innerHeight - r.bottom - GAP - PAD, above = r.top - GAP - PAD;
    let side = 'below';
    if (p.height > below) {
      if (p.height <= above) side = 'above';
      else {
        // Neither side fits: take the roomier side and let the table scroll,
        // so the panel never covers its own trigger.
        side = above > below ? 'above' : 'below';
        panel.style.maxHeight = Math.max(80, side === 'above' ? above : below) + 'px';
        p = panel.getBoundingClientRect();
      }
    }
    let top = side === 'below' ? r.bottom + GAP : r.top - p.height - GAP;
    top = Math.min(Math.max(PAD, top), window.innerHeight - p.height - PAD);
    const left = Math.min(Math.max(PAD, r.left), window.innerWidth - p.width - PAD);
    panel.style.left = Math.max(PAD, left) + 'px';
    panel.style.top = top + 'px';
  }

  const triggerOf = el => el && el.closest ? el.closest('.field-ref') : null;
  document.addEventListener('pointerover', e => {
    const t = triggerOf(e.target);
    if (t && e.pointerType !== 'touch' && t !== active) open(t);
    else if (t === active) cancelClose();
  });
  document.addEventListener('pointerout', e => {
    const t = triggerOf(e.target);
    if (t && t === active && !t.contains(e.relatedTarget) && !panel.contains(e.relatedTarget)) closeSoon();
  });
  document.addEventListener('focusin', e => {
    const t = triggerOf(e.target);
    if (t && !refocusing) open(t);
  });
  document.addEventListener('focusout', e => {
    // Clicking into the panel to read or copy blurs the trigger: keep it open.
    if (triggerOf(e.target) === active && !overPanel && !panel.contains(e.relatedTarget)) closeSoon();
  });
  document.addEventListener('click', e => {
    const t = triggerOf(e.target);
    if (!t) return;
    e.preventDefault(); e.stopPropagation();       // do not expand/collapse the log row
    if (t !== active || !isOpen()) open(t);
  }, true);
  panel.addEventListener('pointerenter', () => { overPanel = true; cancelClose(); });
  panel.addEventListener('pointerleave', () => { overPanel = false; closeSoon(); });
  document.addEventListener('pointerdown', e => {
    if (isOpen() && !panel.contains(e.target) && !(active && active.contains(e.target))) close();
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && isOpen()) {
      const t = active;
      const hadFocus = panel.contains(document.activeElement);
      close();
      if (t && hadFocus) {   // focus was in the panel: give it back without reopening
        refocusing = true;
        try { t.focus({preventScroll: true}); } finally { refocusing = false; }
      }
    }
  });
  window.addEventListener('resize', () => { if (isOpen()) close(); });
  document.addEventListener('scroll', e => {
    if (!isOpen() || (e.target instanceof Node && panel.contains(e.target))) return;
    if (performance.now() - openedAt < SETTLE_MS) place(); else close();
  }, true);

  window.MS = window.MS || {};
  MS.fieldRef = {
    canonical,
    // Markup for a value cell: a focusable trigger when a table explains this
    // field in this event, else the escaped value. ``fields`` is the event's
    // full field map (context and event ID come from it).
    trigger(field, value, fields) {
      const esc = MS.escape;
      const table = tableFor(String(field).toLowerCase(), value, fields || {});
      if (!table) return esc(value);
      return `<button type="button" class="field-ref" data-ref="${esc(table.dataset.ref)}" data-value="${esc(value)}"`
        + ` aria-controls="field-reference" aria-expanded="false" aria-label="${esc(field)} ${esc(value)}: show reference">`
        + `<span class="field-ref-value">${esc(value)}</span><span class="field-ref-badge" aria-hidden="true">?</span></button>`;
    },
  };
})();
