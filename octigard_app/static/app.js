/* OCTIGARD DASHBOARD — all state comes from /api/state (engine-produced).
   Nothing here invents chip state: the map, tables and log render the
   model exactly as the server reports it. */
'use strict';

const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const hex = x => '0x' + (x >>> 0).toString(16).toUpperCase().padStart(8, '0');

/* ---- access token: from the install printout URL (?token=...), kept in
   sessionStorage, sent as a header on every control call. ---- */
let token = new URLSearchParams(location.search).get('token')
  || sessionStorage.getItem('octigard_token') || '';
if (token) { sessionStorage.setItem('octigard_token', token); $('token').value = token; }
$('token').addEventListener('change', () => {
  token = $('token').value.trim();
  sessionStorage.setItem('octigard_token', token);
  refresh();
});

async function act(path, payload) {
  let j;
  try {
    const r = await fetch(path, { method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Octigard-Token': token },
      body: JSON.stringify(payload) });
    j = await r.json();
    if (r.status === 403) $('tokenstate').textContent = 'token rejected — paste the per-install token';
    else if (token) $('tokenstate').textContent = 'token accepted';
  } catch (e) { j = { ok: false, error: String(e) }; }
  const m = $('msg');
  m.textContent = path + ' → ' + JSON.stringify(j);
  m.style.color = j.ok ? '#7dc383' : '#e06c5c';
  refresh();
  return j;
}

const v = id => $(id).value;
const n = id => parseInt(v(id), 10);
const optNum = id => { const x = v(id); return x === '' ? null : parseInt(x, 10); };

function fillCellSelects() {
  for (const id of ['o_src', 'o_dst', 's_src', 's_dst', 'a_src', 'a_dst']) {
    const sel = $(id);
    if (!sel.options.length)
      for (let i = 0; i < 8; i++) sel.add(new Option('CELL ' + i, i));
  }
  for (const id of ['o_dst', 's_dst', 'a_dst']) $(id).value = 1;
}

/* ---- fabric map ---- */
const CX = 280, CY = 205, R = 148;
const cellPos = i => {
  const a = (-90 + i * 45) * Math.PI / 180;
  return [CX + R * Math.cos(a), CY + R * Math.sin(a)];
};
const packetDots = new Map();   // key -> {el, frac}

function renderMap(s) {
  const svg = $('map');
  const NS = 'http://www.w3.org/2000/svg';
  let links = '', nodes = '';
  for (const r of s.sessions) {
    const [x1, y1] = cellPos(r.src), [x2, y2] = cellPos(r.dst);
    const cls = !r.open ? 'closed' : (r.authorised && r.Q === 1 ? 'open' : 'blocked');
    links += `<line class="link ${cls}" x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}"/>`;
  }
  s.cells.forEach(c => {
    const [x, y] = cellPos(c.id);
    const dev = s.devices.find(d => d.cell === c.id);
    nodes += `<g><circle class="map-cell" cx="${x}" cy="${y}" r="27"/>` +
      `<text class="map-label" x="${x}" y="${y + 1}">C${c.id}</text>` +
      `<text class="map-label" x="${x}" y="${y + 14}" style="font-size:9px;fill:#9a958a">q:${c.ingress}</text>` +
      (dev ? `<text class="map-dev${dev.connected ? '' : ' off'}" x="${x}" y="${y + 42}">${esc(dev.id)}${dev.connected ? '' : ' (off)'}</text>` : '') +
      `</g>`;
  });
  svg.innerHTML = links + nodes + '<g id="players"></g>';
  const layer = svg.querySelector('#players');

  // Desired packet positions, from engine state only:
  // outstanding at source -> 0.15 along the link; in the destination
  // ingress queue -> 0.85; delivered this tick -> at the destination.
  const desired = new Map();
  for (const r of s.sessions)
    if (r.outstanding !== null)
      desired.set(`p-${r.src}-${r.dst}-${r.outstanding_seq}`, { s: r.src, d: r.dst, frac: 0.15, done: false });
  for (const c of s.cells)
    for (const p of c.ingress_packets)
      desired.set(`p-${p.src}-${c.id}-${p.seq}`, { s: p.src, d: c.id, frac: 0.85, done: false });
  for (const [tk, key, seq] of s.deliveries)
    if (tk === s.tick)
      desired.set(`p-${key[0]}-${key[1]}-${seq}`, { s: key[0], d: key[1], frac: 1.0, done: true });

  for (const [key, dot] of desired) {
    const [x1, y1] = cellPos(dot.s), [x2, y2] = cellPos(dot.d);
    const x = x1 + (x2 - x1) * dot.frac, y = y1 + (y2 - y1) * dot.frac;
    let rec = packetDots.get(key);
    if (!rec) {
      const el = document.createElementNS(NS, 'circle');
      el.setAttribute('r', '6'); el.setAttribute('class', 'packet');
      rec = { el }; packetDots.set(key, rec);
    }
    rec.el.setAttribute('class', 'packet' + (dot.done ? ' delivered' : ''));
    rec.el.style.transform = `translate(${x}px, ${y}px)`;
    layer.appendChild(rec.el);
  }
  for (const [key, rec] of [...packetDots])
    if (!desired.has(key)) { rec.el.remove(); packetDots.delete(key); }
}

/* ---- panels ---- */
function renderBar(s) {
  const c = s.counters;
  $('bar').innerHTML =
    `TICK <b>${s.tick}</b> EPOCH <b>${s.epoch}</b> LANES <b>${s.lanes}</b>` +
    ` ADMITTED <b>${c.admitted}</b> DELIVERED <b>${c.delivered}</b> BYTES <b>${c.bytes}</b>` +
    ` HELD <b>${c.held}</b> CLEARED <b>rev ${c.cleared.revocation} / exp ${c.cleared.expiry} / epoch ${c.cleared.epoch}</b>` +
    ` PEAK QUEUE per-cell <b>${c.peak_queue.per_cell}</b> aggregate <b>${c.peak_queue.aggregate}</b>` +
    ` LANE LOADS <b>${c.lane_loads.join(', ')}</b>`;
}

function renderDevices(s) {
  // keep the device/target selects in step with the device list
  const devSel = $('d_dev'), tgtSel = $('d_tgt');
  const curD = devSel.value, curT = tgtSel.value;
  if (devSel.options.length !== s.devices.length + 0) {
    devSel.innerHTML = ''; tgtSel.innerHTML = '';
    for (const d of s.devices) {
      devSel.add(new Option(d.id, d.id));
      tgtSel.add(new Option(d.id, d.id));
    }
    for (let i = 0; i < 8; i++) tgtSel.add(new Option('CELL ' + i, i));
    if (curD) devSel.value = curD;
    if (curT) tgtSel.value = curT;
  }
  $('devices').innerHTML = s.devices.map(d => {
    const sess = d.sessions.map(x =>
      `<div class="row">${x.direction === 'out' ? '→' : '←'} cell ${x.peer_cell}: ` +
      (x.open ? (x.authorised ? '<b>agreement live</b>' : '<span class="bad">not authorised</span>')
              : '<span class="dim">agreement closed</span>') +
      ` · attestation ${x.att_valid ? '<span class="ok">VALID</span>' : '<span class="bad">INVALID</span>'}` +
      ` · quota ${x.quota_used}/${x.quota} · R ${x.R}/${x.tau_g} · Q ${x.Q}</div>`).join('');
    const last = d.inbox.length ? d.inbox[d.inbox.length - 1] : null;
    return `<div class="device"><h3>${esc(d.id)} <span class="type">${esc(d.type)}</span></h3>` +
      `<span class="pill ${d.connected ? 'on' : 'off'}">${d.connected ? 'CONNECTED' : 'DISCONNECTED'}</span>` +
      `<div class="row">cell <b>${d.cell}</b>` +
      (d.connected ? ` · since tick <b>${d.connected_tick}</b> · ${esc(d.connected_wall || '')}` : '') + `</div>` +
      (sess || '<div class="row dim">no agreements</div>') +
      `<div class="row">delivered to device: <b>${d.delivered_to_device}</b>` +
      (last ? ` · last: word ${hex(last.word || 0)} from cell ${last.from_cell} (tick ${last.tick})` : '') + `</div>` +
      `<button class="small ghost" data-devact="${d.connected ? 'disconnect' : 'connect'}" data-dev="${esc(d.id)}">${d.connected ? 'DISCONNECT' : 'CONNECT'}</button></div>`;
  }).join('');
  document.querySelectorAll('[data-devact]').forEach(b =>
    b.addEventListener('click', () =>
      act('/api/device/' + b.dataset.devact, { device: b.dataset.dev })));
}

function renderSessions(s) {
  if (!s.sessions.length) {
    $('sessions').innerHTML = '<span class="dim">No connect records. Open an agreement to create one.</span>';
    return;
  }
  $('sessions').innerHTML = '<table><tr><th>pair</th><th>devices</th><th>job</th><th>ep</th><th>state</th><th>guards src/dst</th><th>R / τg</th><th>Q gate</th><th>quota used</th><th>next seq</th><th>in flight</th><th>attestation</th><th>B2 snaps</th></tr>' +
    s.sessions.map(r => '<tr><td>' + r.key + '</td>' +
      '<td>' + (r.src_device || '—') + ' → ' + (r.dst_device || '—') + '</td>' +
      '<td>' + esc(r.job) + (r.atomic ? ' (atomic)' : '') + '</td><td>' + r.epoch + '</td>' +
      '<td>' + (r.open ? (r.authorised ? '<span class="ok">OPEN</span>' : '<span class="bad">OPEN, NOT AUTHORISED</span>') : '<span class="dim">CLOSED</span>') + '</td>' +
      '<td>' + r.src_guard + ' / ' + r.dst_guard + '</td><td>' + r.R + ' / ' + r.tau_g + '</td>' +
      '<td>Q=' + r.Q + ' gate=' + r.gate + (r.quenched ? ' <span class="bad">QUENCHED</span>' : '') + '</td>' +
      '<td>' + r.quota_used + ' / ' + r.quota + '</td><td>' + r.next_seq + '</td>' +
      '<td>' + (r.outstanding !== null ? 'word ' + hex(r.outstanding) : (r.batch ? 'batch ×' + r.batch : '-')) + '</td>' +
      '<td>' + (r.att_valid ? '<span class="ok">VALID</span>' : '<span class="bad">INVALID</span>') + '</td>' +
      '<td>' + r.snap_src + ' / ' + r.snap_dst + '</td></tr>').join('') + '</table>';
}

function renderCells(s) {
  $('cells').innerHTML = s.cells.map(c =>
    '<div class="cell"><h3>CELL ' + c.id + (c.device ? ' · ' + esc(c.device) : '') + '</h3>' +
    'guard (cell G_i): ' + c.guard + (c.halted ? ' HALTED' : '') + '<br>' +
    '<span class="regs">regs: ' + c.registers.map(hex).join(' ') + '</span><br>' +
    'ingress queue: ' + c.ingress + ' &nbsp; instructions: ' + c.instructions + '<br>' +
    'received: ' + (Object.keys(c.received).length
      ? Object.entries(c.received).map(([k, val]) => 'from ' + k + ': ' + hex(val)).join('; ')
      : '<span class="dim">none</span>') + '</div>').join('');
}

function renderEvents(s) {
  $('events').innerHTML = s.events.slice().reverse().map(e =>
    `<div><span class="dim">[t${e.tick}]</span> <span class="k${e.kind.includes('DENIED') ? ' denied' : ''}">${esc(e.kind)}</span> ${esc(e.detail)}</div>`).join('');
}

async function refresh() {
  try {
    const s = await (await fetch('/api/state')).json();
    renderBar(s); renderMap(s); renderDevices(s);
    renderSessions(s); renderCells(s); renderEvents(s);
  } catch (e) { /* server not up yet; next poll retries */ }
}

/* ---- controls ---- */
$('d_send').addEventListener('click', () =>
  act('/api/device/send', { device: v('d_dev'), target: isNaN(+v('d_tgt')) ? v('d_tgt') : +v('d_tgt'), word: v('d_word') }));
$('d_open').addEventListener('click', () =>
  act('/api/device/open', { device: v('d_dev'), target: isNaN(+v('d_tgt')) ? v('d_tgt') : +v('d_tgt'), quota: n('d_quota'), ttl_req: optNum('d_ttl') }));
$('o_open').addEventListener('click', () =>
  act('/api/open', { src: v('o_src'), dst: v('o_dst'), job: v('o_job'), cls: n('o_cls'), quota: n('o_quota'), ttl_req: optNum('o_ttl'), atomic: $('o_atomic').checked }));
$('s_send').addEventListener('click', () =>
  act('/api/send', { src: v('s_src'), dst: v('s_dst'), word: v('s_word') }));
$('s_batch').addEventListener('click', () =>
  act('/api/batch', { src: v('s_src'), dst: v('s_dst'), words: v('s_words').split(',').map(x => x.trim()).filter(x => x) }));
$('a_revoke').addEventListener('click', () => act('/api/revoke', { src: v('a_src'), dst: v('a_dst') }));
$('a_quell').addEventListener('click', () => act('/api/quell', { src: v('a_src'), dst: v('a_dst') }));
$('a_restore').addEventListener('click', () => act('/api/restore', { src: v('a_src'), dst: v('a_dst') }));
$('a_reverify').addEventListener('click', () => act('/api/reverify', { src: v('a_src'), dst: v('a_dst') }));
$('t_run').addEventListener('click', () => act('/api/tick', { n: n('t_n') }));
$('e_adv').addEventListener('click', () => act('/api/epoch', { epoch: n('e_n') }));
$('r_reset').addEventListener('click', () => act('/api/reset', {}));

let autoTick = null;
$('t_auto').addEventListener('click', () => {
  if (autoTick) { clearInterval(autoTick); autoTick = null; $('t_auto').textContent = 'AUTO-TICK: OFF'; }
  else { autoTick = setInterval(() => act('/api/tick', { n: 1 }), 900); $('t_auto').textContent = 'AUTO-TICK: ON'; }
});

fillCellSelects();
refresh();
setInterval(refresh, 600);
