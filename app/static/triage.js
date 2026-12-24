// Flow triage page: upload a CICFlowMeter CSV, show verdicts, checks and (if labelled) a self-score.
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const num = (n) => Number(n).toLocaleString('en-US');
const pct = (x, d = 1) => (x == null ? '–' : (100 * x).toFixed(x > 0 && x < 0.001 ? 2 : d) + '%');
let picked = null, last = null, filter = 'all';

const file = $('#file'), drop = $('#drop');
function pick(f) {
  picked = f || null;
  $('#drop-title').textContent = f ? `${f.name} · ${(f.size / 1e6).toFixed(1)} MB` : 'Drop a flow CSV here, or choose a file';
  $('#go').disabled = !f;
}
file.addEventListener('change', () => pick(file.files[0]));
['dragenter', 'dragover'].forEach((e) => drop.addEventListener(e, (ev) => { ev.preventDefault(); drop.classList.add('over'); }));
['dragleave', 'drop'].forEach((e) => drop.addEventListener(e, (ev) => { ev.preventDefault(); drop.classList.remove('over'); }));
drop.addEventListener('drop', (ev) => pick(ev.dataTransfer.files[0]));

async function run(body) {
  $('#error').hidden = true; $('#busy').hidden = false; $('#go').disabled = true; $('#sample').disabled = true;
  const started = Date.now();
  const tick = setInterval(() => { $('#busy-text').textContent = `Analysing… ${Math.round((Date.now() - started) / 1000)} s`; }, 500);
  try {
    const res = await fetch('/api/flows/analyze', { method: 'POST', body });
    const data = await res.json().catch(() => ({ error: `The server answered ${res.status} without details.` }));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    last = data; render(data);
  } catch (e) {
    $('#error').textContent = e.message; $('#error').hidden = false;
  } finally {
    clearInterval(tick); $('#busy').hidden = true; $('#go').disabled = !picked; $('#sample').disabled = false;
  }
}
$('#form').addEventListener('submit', (ev) => {
  ev.preventDefault(); if (!picked) return;
  const fd = new FormData(); fd.append('file', picked); fd.append('budget', $('#budget').value); run(fd);
});
$('#sample').addEventListener('click', () => { const fd = new FormData(); fd.append('sample', '1'); fd.append('budget', $('#budget').value); run(fd); });

function render(r) {
  $('#results').hidden = false;
  const h = r.model.honest || {};
  $('#limits-text').innerHTML =
    `The "known" detector learned ${r.model.known_types.length} attack types from one test network (${esc(r.model.trained_on)}). ` +
    (h.unseen_median_known != null
      ? `On attack types it had never seen, it caught a median of <b>${pct(h.unseen_median_known)}</b>, and the "unusual" detector caught <b>${pct(h.unseen_median_unusual)}</b>. `
      : '') +
    `So a "normal" verdict means "not like the attacks or oddities we know", not "safe". Treat flags as leads to check. ` +
    `On traffic like the training network, a ${pct(r.model.alert_budget)} budget means about <b>${num(r.model.expected_false_alarms)}</b> false alarms in this file; on a different network, expect more.`;

  const s = r.summary;
  const stat = (cls, v, k, sub) => `<div class="stat ${cls}"><div class="v">${v}</div><div class="k">${k}</div>${sub ? `<div class="s">${sub}</div>` : ''}</div>`;
  $('#summary').innerHTML =
    stat('', num(s.flows), 'flows analysed', `${num(r.file.rows_read)} rows read`) +
    stat('known', num(s.known), 'known attack type', pct(s.known / s.flows)) +
    stat('unusual', num(s.unusual), 'unusual', pct(s.unusual / s.flows)) +
    stat('normal', num(s.normal), 'normal', pct(s.normal / s.flows));

  const icon = { warn: '!', info: 'i', ok: '✓' };
  const checks = r.checks.length ? r.checks : [{ level: 'ok', title: 'No problems found in the file', detail: '' }];
  $('#checks').innerHTML = checks.map((c) => `<li><span class="ico ${c.level}" aria-label="${c.level}">${icon[c.level]}</span><span class="t">${esc(c.title)}</span>${c.detail ? `<span class="d">${esc(c.detail)}</span>` : ''}</li>`).join('');
  $('#filemeta').textContent = `Read as ${r.file.dialect}. ${num(r.file.rows_read)} rows → ${num(r.file.clean)} usable → ${num(r.file.analysed)} distinct flows.`;

  const max = Math.max(1, ...r.by_type.map((t) => t.flows));
  $('#bytype').innerHTML = r.by_type.length
    ? r.by_type.map((t) => `<div class="bar"><span>${esc(t.type)}</span><span class="track"><span class="fill" style="display:block;width:${(100 * t.flows) / max}%"></span></span><span class="n">${num(t.flows)}</span></div>`).join('')
    : '<p class="meta">None. That does not rule out attack types the model has never seen; see the limits above.</p>';

  const ev = r.evaluation;
  $('#eval-card').hidden = !ev;
  if (ev) {
    $('#eval-note').textContent = 'This file has a Label column, so the page checks itself. If its flows were in the training data, these numbers flatter the model: on the built-in sample, which was held out, letting it into training raised the catch rate from 80% to 98%.';
    $('#eval-summary').innerHTML = stat('known', pct(ev.caught), 'of labelled attacks flagged', `${num(ev.attacks)} attack flows`) + stat('normal', pct(ev.false_alarms, 2), 'of benign flows flagged', `${num(ev.benign)} benign flows`);
    $('#eval-table tbody').innerHTML = ev.by_type.map((t) => `<tr><td>${esc(t.type)}</td><td class="n">${num(t.flows)}</td><td class="n">${pct(t.caught)}</td><td class="n">${pct(t.named_right)}</td><td><span class="pill ${t.seen_in_training ? 'yes' : 'no'}">${t.seen_in_training ? 'known' : 'new type'}</span></td></tr>`).join('');
  }

  const src = r.by_source || [];
  $('#src-card').hidden = !src.length;
  $('#src-table tbody').innerHTML = src.map((x) => `<tr><td>${esc(x.src)}</td><td class="n">${num(x.flows)}</td><td class="n">${num(x.known)}</td><td class="n">${num(x.unusual)}</td><td class="n">${pct(x.flagged_share)}</td><td>${esc(x.top_type)}</td></tr>`).join('');
  drawFlagged();
}

function drawFlagged() {
  const rows = last.flagged.filter((x) => filter === 'all' || x.verdict === filter);
  const ctx = ['Src IP', 'Dst IP', 'Dst Port', 'Timestamp'].filter((c) => last.flagged.some((x) => c in x));
  const hasLabel = last.flagged.some((x) => 'label' in x);
  $('#flag-count').textContent = `(${num(last.summary.known + last.summary.unusual)} in total; the ${num(last.flagged.length)} highest-scoring shown)`;
  $('#flag-table thead').innerHTML = `<tr><th>Verdict</th><th>Type or reason</th><th class="n">Score</th>${ctx.map((c) => `<th>${c}</th>`).join('')}<th class="n">Duration ms</th><th class="n">Packets out / in</th>${hasLabel ? '<th>Label</th>' : ''}</tr>`;
  $('#flag-table tbody').innerHTML = rows.map((x) => `<tr><td><span class="pill ${x.verdict}">${x.verdict}</span></td><td>${esc(x.type || x.why)}</td><td class="n">${x.score.toFixed(2)}</td>${ctx.map((c) => `<td>${esc(x[c])}</td>`).join('')}<td class="n">${num(x.duration_ms)}</td><td class="n">${num(x.fwd_pkts)} / ${num(x.bwd_pkts)}</td>${hasLabel ? `<td>${esc(x.label)}</td>` : ''}</tr>`).join('') || '<tr><td colspan="8" class="meta">Nothing flagged in this group.</td></tr>';
}
document.querySelectorAll('.chip').forEach((b) => b.addEventListener('click', () => {
  document.querySelectorAll('.chip').forEach((c) => c.classList.toggle('on', c === b)); filter = b.dataset.f; drawFlagged();
}));
$('#export').addEventListener('click', () => {
  if (!last) return;
  const cols = Object.keys(last.flagged[0] || {});
  const q = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const csv = [cols.join(','), ...last.flagged.map((x) => cols.map((c) => q(x[c])).join(','))].join('\n');
  const a = Object.assign(document.createElement('a'), { href: URL.createObjectURL(new Blob([csv], { type: 'text/csv' })), download: 'flagged_flows.csv' });
  a.click(); URL.revokeObjectURL(a.href);
});
