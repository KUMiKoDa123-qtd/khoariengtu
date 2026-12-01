/* Kho Riêng Tư — kho ảnh/video/tài liệu mã hoá AES-256, chạy offline.
   Không có cửa sau: mất mật khẩu là mất dữ liệu. */
'use strict';

const $ = s => document.querySelector(s);
const TE = new TextEncoder(), TD = new TextDecoder();
const CHUNK = 2 * 1024 * 1024;   // 2 MB mỗi khối
const ITER  = 250000;            // PBKDF2
const DB_NAME = 'khoRiengTu', DB_VER = 1;

let db = null, dek = null, items = [], folders = ['Chung'];
let curFolder = 'all', searchQ = '', picking = false, sel = new Set();
let thumbUrls = new Map(), viewerUrl = null, viewerItem = null;
let autoLockSec = 60, lockTimer = null;

/* ================= IndexedDB ================= */
function openDb() {
  return new Promise((res, rej) => {
    const r = indexedDB.open(DB_NAME, DB_VER);
    r.onupgradeneeded = () => {
      const d = r.result;
      if (!d.objectStoreNames.contains('meta'))   d.createObjectStore('meta');
      if (!d.objectStoreNames.contains('items'))  d.createObjectStore('items', { keyPath: 'id' });
      if (!d.objectStoreNames.contains('chunks')) d.createObjectStore('chunks');
      if (!d.objectStoreNames.contains('thumbs')) d.createObjectStore('thumbs');
    };
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
const rq = r => new Promise((res, rej) => { r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
const st = (s, m) => db.transaction(s, m).objectStore(s);
const dbGet = (s, k) => rq(st(s, 'readonly').get(k));
const dbAll = s => rq(st(s, 'readonly').getAll());
const dbDel = (s, k) => rq(st(s, 'readwrite').delete(k));
const dbClear = s => rq(st(s, 'readwrite').clear());
function dbPut(s, v, k) { const o = st(s, 'readwrite'); return rq(k === undefined ? o.put(v) : o.put(v, k)); }

/* ================= Mã hoá ================= */
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
const u8  = x => x instanceof Uint8Array ? x : new Uint8Array(x);
const b64 = a => btoa(String.fromCharCode.apply(null, u8(a)));
const ub64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function kekFrom(pw, salt) {
  const base = await crypto.subtle.importKey('raw', TE.encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: u8(salt), iterations: ITER, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function encB(key, bytes) {
  const iv = rnd(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes);
  return { iv, ct };
}
const decB = (key, iv, ct) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: u8(iv) }, key, ct);
const impDek = raw => crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);

async function createVault(pw) {
  const salt = rnd(16), kek = await kekFrom(pw, salt), raw = rnd(32);
  const { iv, ct } = await encB(kek, raw);
  await dbPut('meta', { salt, iter: ITER, dekIv: iv, dekCt: ct, created: Date.now() }, 'vault');
  dek = await impDek(raw);
}
async function unlockVault(pw) {
  const v = await dbGet('meta', 'vault');
  const kek = await kekFrom(pw, v.salt);
  const raw = await decB(kek, v.dekIv, v.dekCt);   // sai mật khẩu => throw
  dek = await impDek(raw);
}
async function changePw(oldPw, newPw) {
  const v = await dbGet('meta', 'vault');
  const raw = await decB(await kekFrom(oldPw, v.salt), v.dekIv, v.dekCt);
  const salt = rnd(16);
  const { iv, ct } = await encB(await kekFrom(newPw, salt), raw);
  await dbPut('meta', { salt, iter: ITER, dekIv: iv, dekCt: ct, created: v.created }, 'vault');
}

/* ================= Tiện ích ================= */
function kindOf(type, name) {
  const t = (type || '').toLowerCase(), n = (name || '').toLowerCase();
  if (t.startsWith('image/') || /\.(jpe?g|png|gif|webp|heic|heif|bmp)$/.test(n)) return 'image';
  if (t.startsWith('video/') || /\.(mp4|mov|m4v|webm|3gp|avi|mkv)$/.test(n)) return 'video';
  if (t === 'application/pdf' || n.endsWith('.pdf')) return 'pdf';
  if (t.startsWith('audio/') || /\.(mp3|m4a|wav|aac)$/.test(n)) return 'audio';
  return 'file';
}
const ICON = { image: '🖼', video: '🎬', pdf: '📄', audio: '🎵', file: '📎' };
function fmt(b) {
  if (b < 1024) return b + ' B';
  if (b < 1048576) return (b / 1024).toFixed(0) + ' KB';
  if (b < 1073741824) return (b / 1048576).toFixed(1) + ' MB';
  return (b / 1073741824).toFixed(2) + ' GB';
}
function stamp() {
  const d = new Date(), p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}`;
}
function show(id) { document.querySelectorAll('.screen').forEach(s => s.classList.toggle('on', s.id === id)); }
function sheet(html) { $('#sheetBox').innerHTML = html; $('#sheet').classList.add('on'); }
function closeSheet() { $('#sheet').classList.remove('on'); $('#sheetBox').innerHTML = ''; }
function prog(on, txt, pct, sub) {
  $('#prog').classList.toggle('on', !!on);
  if (txt !== undefined) $('#progTxt').textContent = txt;
  if (pct !== undefined) $('#progBar').style.width = Math.round(pct * 100) + '%';
  $('#progSub').textContent = sub || '';
}
function download(blob, name) {
  const u = URL.createObjectURL(blob), a = document.createElement('a');
  a.href = u; a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(u), 60000);
}

/* ================= Nhập file ================= */
async function makeThumb(file) {
  const k = kindOf(file.type, file.name);
  if (k === 'image') {
    const bmp = await createImageBitmap(file);
    const b = await drawThumb(bmp, bmp.width, bmp.height);
    if (bmp.close) bmp.close();
    return b;
  }
  if (k === 'video') return videoThumb(file);
  return null;
}
function drawThumb(src, w, h) {
  const max = 420, s = Math.min(1, max / Math.max(w || 1, h || 1));
  const c = document.createElement('canvas');
  c.width = Math.max(1, Math.round((w || max) * s));
  c.height = Math.max(1, Math.round((h || max) * s));
  c.getContext('2d').drawImage(src, 0, 0, c.width, c.height);
  return new Promise(r => c.toBlob(r, 'image/jpeg', 0.72));
}
function videoThumb(file) {
  return new Promise(resolve => {
    const url = URL.createObjectURL(file), v = document.createElement('video');
    let done = false;
    const fin = b => { if (done) return; done = true; URL.revokeObjectURL(url); resolve(b); };
    const to = setTimeout(() => fin(null), 7000);
    v.muted = true; v.playsInline = true; v.preload = 'metadata';
    v.onloadeddata = () => { try { v.currentTime = Math.min(1, (v.duration || 4) / 4); } catch (e) { fin(null); } };
    v.onseeked = async () => {
      clearTimeout(to);
      try { fin(await drawThumb(v, v.videoWidth, v.videoHeight)); } catch (e) { fin(null); }
    };
    v.onerror = () => { clearTimeout(to); fin(null); };
    v.src = url;
  });
}
let curImportId = null;
async function delItemData(id) {
  if (!id) return;
  for (let i = 0; i < 4096; i++) {
    const r = await dbGet('chunks', id + '|' + i);
    if (!r) break;
    await dbDel('chunks', id + '|' + i);
  }
  await dbDel('thumbs', id);
}
async function addFile(file, folder, onProg) {
  const id = Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
  curImportId = id;
  const n = Math.max(1, Math.ceil(file.size / CHUNK));
  for (let i = 0; i < n; i++) {
    const buf = await file.slice(i * CHUNK, Math.min(file.size, (i + 1) * CHUNK)).arrayBuffer();
    const { iv, ct } = await encB(dek, buf);
    await dbPut('chunks', { iv, ct }, id + '|' + i);
    if (onProg) onProg((i + 1) / n);
  }
  let hasThumb = false;
  try {
    const tb = await makeThumb(file);
    if (tb) { const { iv, ct } = await encB(dek, await tb.arrayBuffer()); await dbPut('thumbs', { iv, ct }, id); hasThumb = true; }
  } catch (e) { /* bỏ qua, dùng icon thay thế */ }
  const meta = {
    id, name: file.name || 'khong-ten', type: file.type || '',
    size: file.size, folder: folder || 'Chung', chunks: n, thumb: hasThumb, added: Date.now()
  };
  await dbPut('items', meta);
  items.push(meta);
  return meta;
}
async function freeSpace() {
  try {
    if (navigator.storage && navigator.storage.estimate) {
      const e = await navigator.storage.estimate();
      if (e && e.quota) return e.quota - (e.usage || 0);
    }
  } catch (err) {}
  return null;
}
async function importFiles(list) {
  const files = Array.from(list || []);
  if (!files.length) return;
  const total = files.reduce((a, f) => a + f.size, 0);
  const free = await freeSpace();
  if (free !== null && total > free * 0.95) {
    alert('Không đủ chỗ trống cho ' + fmt(total) + '.\nApp còn trống khoảng ' + fmt(free) +
      '.\n\nHãy xoá bớt file trong kho, hoặc dọn dung lượng iPhone rồi thử lại.');
    return;
  }
  const folder = curFolder === 'all' ? 'Chung' : curFolder;
  prog(true, 'Đang mã hoá…', 0, '');
  let ok = 0;
  const errs = [];
  for (let i = 0; i < files.length; i++) {
    const f = files[i];
    prog(true, `Đang mã hoá ${i + 1}/${files.length}`, 0, f.name + ' — ' + fmt(f.size));
    try {
      await addFile(f, folder, p => prog(true, undefined, p, f.name + ' — ' + fmt(f.size)));
      ok++;
    } catch (e) {
      console.error(e);
      errs.push((f.name || 'file') + ': ' + (e && e.name ? e.name + ' — ' : '') + (e && e.message ? e.message : String(e)));
      try { await delItemData(curImportId); } catch (x) {}
    }
  }
  prog(false);
  await loadFolders();
  render();
  updateUse();
  if (errs.length) {
    alert('Đã thêm ' + ok + ' file.\n' + errs.length + ' file lỗi:\n\n' + errs.join('\n\n') +
      '\n\nChụp màn hình thông báo này gửi lại để sửa.');
  }
}

/* ================= Giải mã / xem ================= */
async function itemBlob(meta, onProg) {
  const parts = [];
  for (let i = 0; i < meta.chunks; i++) {
    const r = await dbGet('chunks', meta.id + '|' + i);
    if (!r) throw new Error('thiếu khối ' + i);
    parts.push(await decB(dek, r.iv, r.ct));
    if (onProg) onProg((i + 1) / meta.chunks);
  }
  return new Blob(parts, { type: meta.type || 'application/octet-stream' });
}
async function thumbUrl(meta) {
  if (thumbUrls.has(meta.id)) return thumbUrls.get(meta.id);
  if (!meta.thumb) return null;
  try {
    const r = await dbGet('thumbs', meta.id);
    const pt = await decB(dek, r.iv, r.ct);
    const u = URL.createObjectURL(new Blob([pt], { type: 'image/jpeg' }));
    thumbUrls.set(meta.id, u);
    return u;
  } catch (e) { return null; }
}
async function openViewer(meta) {
  viewerItem = meta;
  $('#vName').textContent = meta.name;
  $('#vBody').innerHTML = '<div class="vdoc">Đang giải mã…</div>';
  $('#viewer').classList.add('on');
  try {
    const blob = await itemBlob(meta, p => { const e = $('#vBody').firstChild; if (e) e.textContent = 'Đang giải mã… ' + Math.round(p * 100) + '%'; });
    if (viewerUrl) URL.revokeObjectURL(viewerUrl);
    viewerUrl = URL.createObjectURL(blob);
    const k = kindOf(meta.type, meta.name);
    const body = $('#vBody');
    if (k === 'image') body.innerHTML = `<img src="${viewerUrl}" alt="">`;
    else if (k === 'video') body.innerHTML = `<video src="${viewerUrl}" controls playsinline autoplay></video>`;
    else if (k === 'audio') body.innerHTML = `<audio src="${viewerUrl}" controls style="width:90%"></audio>`;
    else {
      body.innerHTML = `<div class="vdoc"><div style="font-size:52px">${ICON[k]}</div>
        <div style="color:#e8edf7;font-size:15px;word-break:break-all">${meta.name}</div>
        <div>${fmt(meta.size)}</div>
        <button class="btn" id="vOpen" style="max-width:260px">Mở file</button>
        <small style="color:#93a2c4">File mở ra ở tab mới — nhớ đóng tab đó sau khi xem.</small></div>`;
      const ob = document.getElementById('vOpen');
      if (ob) ob.onclick = () => window.open(viewerUrl, '_blank');
    }
  } catch (e) {
    $('#vBody').innerHTML = '<div class="vdoc">Không giải mã được file này.</div>';
  }
}
function closeViewer() {
  $('#viewer').classList.remove('on');
  $('#vBody').innerHTML = '';
  if (viewerUrl) { URL.revokeObjectURL(viewerUrl); viewerUrl = null; }
  viewerItem = null;
}
async function delItems(ids) {
  for (const id of ids) {
    const m = items.find(x => x.id === id);
    if (!m) continue;
    for (let i = 0; i < m.chunks; i++) await dbDel('chunks', id + '|' + i);
    if (m.thumb) await dbDel('thumbs', id);
    await dbDel('items', id);
    if (thumbUrls.has(id)) { URL.revokeObjectURL(thumbUrls.get(id)); thumbUrls.delete(id); }
  }
  items = items.filter(x => !ids.includes(x.id));
  render(); updateUse();
}

/* ================= Hiển thị ================= */
async function loadFolders() {
  const set = new Set(['Chung']);
  items.forEach(i => set.add(i.folder || 'Chung'));
  const saved = await dbGet('meta', 'folders');
  (saved || []).forEach(f => set.add(f));
  folders = Array.from(set);
  renderChips();
}
function renderChips() {
  const c = $('#chips');
  const counts = {};
  items.forEach(i => { counts[i.folder] = (counts[i.folder] || 0) + 1; });
  let h = `<div class="chip ${curFolder === 'all' ? 'on' : ''}" data-f="all">Tất cả (${items.length})</div>`;
  folders.forEach(f => {
    h += `<div class="chip ${curFolder === f ? 'on' : ''}" data-f="${f.replace(/"/g, '')}">${f} (${counts[f] || 0})</div>`;
  });
  h += `<div class="chip" data-new="1">+ Thư mục</div>`;
  c.innerHTML = h;
  c.querySelectorAll('.chip').forEach(el => el.onclick = () => {
    if (el.dataset.new) return newFolder();
    curFolder = el.dataset.f; renderChips(); render();
  });
}
function visible() {
  return items
    .filter(i => curFolder === 'all' || i.folder === curFolder)
    .filter(i => !searchQ || i.name.toLowerCase().includes(searchQ))
    .sort((a, b) => b.added - a.added);
}
function render() {
  const g = $('#grid'), list = visible();
  if (!list.length) {
    g.innerHTML = `<div class="empty" style="grid-column:1/-1">Chưa có gì ở đây.<br>Bấm <b>+ Ảnh</b>, <b>+ Video</b> hoặc <b>+ Tài liệu</b> để thêm.</div>`;
    return;
  }
  g.innerHTML = list.map(m => {
    const k = kindOf(m.type, m.name);
    return `<div class="cell ${sel.has(m.id) ? 'sel' : ''}" data-id="${m.id}">
      <div class="fb"><span>${ICON[k]}</span><small>${m.name}</small></div>
      <div class="tag">${k === 'video' ? '🎬 ' : ''}${fmt(m.size)}</div>
      <div class="tick">✓</div></div>`;
  }).join('');
  g.querySelectorAll('.cell').forEach(el => {
    const id = el.dataset.id, m = items.find(x => x.id === id);
    el.onclick = () => {
      if (picking) {
        if (sel.has(id)) sel.delete(id); else sel.add(id);
        el.classList.toggle('sel'); $('#vaultTitle').textContent = 'Đã chọn ' + sel.size;
      } else openViewer(m);
    };
    thumbUrl(m).then(u => {
      if (!u) return;
      const img = document.createElement('img'); img.src = u; img.alt = '';
      const fb = el.querySelector('.fb'); if (fb) fb.replaceWith(img);
    });
  });
}
function setPicking(on) {
  picking = on; sel.clear();
  $('#fabSel').style.display = on ? 'flex' : 'none';
  document.querySelectorAll('.fab')[0].style.display = on ? 'none' : 'flex';
  $('#vaultTitle').textContent = on ? 'Đã chọn 0' : 'Kho Riêng Tư';
  render();
}
function newFolder() {
  const n = prompt('Tên thư mục mới:');
  if (!n) return;
  const name = n.trim().slice(0, 30);
  if (!name || folders.includes(name)) return;
  folders.push(name);
  dbPut('meta', folders.filter(f => f !== 'Chung'), 'folders');
  curFolder = name; renderChips(); render();
}
async function moveSel() {
  const opts = folders.map(f => `<option value="${f}">${f}</option>`).join('');
  sheet(`<h3>Chuyển ${sel.size} file</h3>
    <select id="mvF" class="fld">${opts}</select>
    <button class="btn" id="mvGo">Chuyển</button>
    <button class="btn ghost" id="mvNo">Huỷ</button>`);
  $('#mvNo').onclick = closeSheet;
  $('#mvGo').onclick = async () => {
    const f = $('#mvF').value;
    for (const id of sel) {
      const m = items.find(x => x.id === id);
      if (m) { m.folder = f; await dbPut('items', m); }
    }
    closeSheet(); setPicking(false); renderChips(); render();
  };
}

/* ================= Sao lưu / phục hồi ================= */
async function exportBackup() {
  prog(true, 'Đang gói bản sao lưu…', 0, '');
  const v = await dbGet('meta', 'vault');
  const head = { v: 1, salt: b64(v.salt), iter: v.iter, dekIv: b64(v.dekIv), dekCt: b64(v.dekCt), items: [] };
  const parts = [];
  for (let n = 0; n < items.length; n++) {
    const m = items[n];
    const e = { id: m.id, name: m.name, type: m.type, size: m.size, folder: m.folder, added: m.added, chunks: m.chunks, thumb: m.thumb, thumbIv: null, thumbLen: 0, ivs: [], lens: [] };
    if (m.thumb) {
      const t = await dbGet('thumbs', m.id);
      if (t) { e.thumbIv = b64(t.iv); e.thumbLen = t.ct.byteLength; parts.push(t.ct); } else e.thumb = false;
    }
    for (let i = 0; i < m.chunks; i++) {
      const c = await dbGet('chunks', m.id + '|' + i);
      e.ivs.push(b64(c.iv)); e.lens.push(c.ct.byteLength); parts.push(c.ct);
    }
    head.items.push(e);
    prog(true, undefined, (n + 1) / items.length, m.name);
  }
  const hb = TE.encode(JSON.stringify(head));
  const len = new Uint8Array(4); new DataView(len.buffer).setUint32(0, hb.length, true);
  const blob = new Blob([TE.encode('KRTV1'), len, hb, ...parts]);
  prog(false);
  download(blob, 'kho-rieng-tu-' + stamp() + '.krt');
}
async function restoreBackup(file, pw) {
  const magic = TD.decode(await file.slice(0, 5).arrayBuffer());
  if (magic !== 'KRTV1') throw new Error('File không phải bản sao lưu của app.');
  const hl = new DataView(await file.slice(5, 9).arrayBuffer()).getUint32(0, true);
  const head = JSON.parse(TD.decode(await file.slice(9, 9 + hl).arrayBuffer()));
  const kek = await kekFrom(pw, ub64(head.salt));
  const raw = await decB(kek, ub64(head.dekIv), ub64(head.dekCt));   // sai mật khẩu => throw
  prog(true, 'Đang phục hồi…', 0, '');
  await dbClear('items'); await dbClear('chunks'); await dbClear('thumbs');
  thumbUrls.forEach(u => URL.revokeObjectURL(u)); thumbUrls.clear();
  await dbPut('meta', { salt: ub64(head.salt), iter: head.iter, dekIv: ub64(head.dekIv), dekCt: ub64(head.dekCt), created: Date.now() }, 'vault');
  dek = await impDek(raw);
  let off = 9 + hl;
  items = [];
  for (let n = 0; n < head.items.length; n++) {
    const e = head.items[n];
    if (e.thumb && e.thumbLen) {
      const ct = await file.slice(off, off + e.thumbLen).arrayBuffer(); off += e.thumbLen;
      await dbPut('thumbs', { iv: ub64(e.thumbIv), ct }, e.id);
    }
    for (let i = 0; i < e.chunks; i++) {
      const L = e.lens[i];
      const ct = await file.slice(off, off + L).arrayBuffer(); off += L;
      await dbPut('chunks', { iv: ub64(e.ivs[i]), ct }, e.id + '|' + i);
    }
    const meta = { id: e.id, name: e.name, type: e.type, size: e.size, folder: e.folder || 'Chung', chunks: e.chunks, thumb: !!e.thumb, added: e.added || Date.now() };
    await dbPut('items', meta); items.push(meta);
    prog(true, undefined, (n + 1) / head.items.length, e.name);
  }
  prog(false);
}

/* ================= Khoá / mở ================= */
function lock() {
  dek = null;
  clearTimeout(lockTimer);
  closeViewer(); closeSheet();
  thumbUrls.forEach(u => URL.revokeObjectURL(u)); thumbUrls.clear();
  $('#grid').innerHTML = ''; sel.clear(); picking = false;
  $('#pwIn').value = ''; $('#lockMsg').textContent = '';
  show('scLock');
}
async function afterUnlock() {
  items = await dbAll('items');
  const al = await dbGet('meta', 'autolock');
  autoLockSec = (al === undefined || al === null) ? 60 : al;
  $('#selLock').value = String(autoLockSec);
  await loadFolders();
  curFolder = 'all'; searchQ = ''; $('#q').value = '';
  show('scVault'); render(); updateUse();
  if (navigator.storage && navigator.storage.persist) {
    try { await navigator.storage.persist(); } catch (e) {}
  }
}
async function updateUse() {
  const used = items.reduce((s, i) => s + i.size, 0);
  $('#useTxt').textContent = 'Đang dùng: ' + fmt(used) + ' — ' + items.length + ' file';
  let sub = '', pct = 0;
  if (navigator.storage && navigator.storage.estimate) {
    try {
      const e = await navigator.storage.estimate();
      if (e.quota) { pct = Math.min(1, (e.usage || 0) / e.quota); sub = fmt(e.usage || 0) + ' / ' + fmt(e.quota) + ' được phép'; }
    } catch (err) {}
  }
  $('#useSub').textContent = sub || 'Lưu trong app, không đồng bộ ra ngoài';
  $('#useBar').style.width = (pct * 100).toFixed(1) + '%';
  if (navigator.storage && navigator.storage.persisted) {
    try {
      const p = await navigator.storage.persisted();
      $('#persistSub').textContent = p
        ? 'Đã bật — iOS sẽ không tự xoá dữ liệu app'
        : 'Chưa bật — nhớ xuất bản sao lưu định kỳ';
    } catch (e) {}
  }
}

/* ================= Gắn sự kiện ================= */
function bind() {
  $('#btnCreate').onclick = async () => {
    const a = $('#pw1').value, b = $('#pw2').value, m = $('#setupMsg');
    if (a.length < 6) return m.textContent = 'Mật khẩu cần ít nhất 6 ký tự.';
    if (a !== b) return m.textContent = 'Hai lần nhập không giống nhau.';
    m.textContent = 'Đang tạo khoá…';
    try { await createVault(a); $('#pw1').value = $('#pw2').value = ''; m.textContent = ''; await afterUnlock(); }
    catch (e) { m.textContent = 'Lỗi tạo kho: ' + e.message; }
  };
  $('#btnUnlock').onclick = async () => {
    const m = $('#lockMsg');
    m.style.color = '#fbbf24'; m.textContent = 'Đang kiểm tra…';
    try { await unlockVault($('#pwIn').value); $('#pwIn').value = ''; m.textContent = ''; await afterUnlock(); }
    catch (e) { m.textContent = 'Mật khẩu không đúng.'; }
  };
  $('#pwIn').onkeydown = e => { if (e.key === 'Enter') $('#btnUnlock').click(); };
  $('#btnLock').onclick = lock;
  $('#btnSettings').onclick = () => { show('scSet'); updateUse(); };
  $('#btnBack').onclick = () => { show('scVault'); render(); };
  $('#btnPick').onclick = () => setPicking(!picking);
  $('#btnAddMedia').onclick = () => $('#fMedia').click();
  $('#btnAddVideo').onclick = () => $('#fVideo').click();
  $('#btnAddDoc').onclick = () => $('#fDoc').click();
  $('#fMedia').onchange = e => { importFiles(e.target.files); e.target.value = ''; };
  $('#fVideo').onchange = e => { importFiles(e.target.files); e.target.value = ''; };
  $('#fDoc').onchange = e => { importFiles(e.target.files); e.target.value = ''; };
  $('#q').oninput = e => { searchQ = e.target.value.trim().toLowerCase(); render(); };
  $('#btnMove').onclick = () => { if (sel.size) moveSel(); };
  $('#btnDelSel').onclick = async () => {
    if (!sel.size) return;
    if (!confirm('Xoá ' + sel.size + ' file khỏi kho? Không hoàn tác được.')) return;
    await delItems(Array.from(sel)); setPicking(false);
  };
  $('#vClose').onclick = closeViewer;
  $('#vSave').onclick = () => {
    if (!viewerUrl || !viewerItem) return;
    const a = document.createElement('a');
    a.href = viewerUrl; a.download = viewerItem.name;
    document.body.appendChild(a); a.click(); a.remove();
  };
  $('#vDel').onclick = async () => {
    if (!viewerItem) return;
    if (!confirm('Xoá "' + viewerItem.name + '" khỏi kho?')) return;
    const id = viewerItem.id; closeViewer(); await delItems([id]);
  };
  $('#sheet').onclick = e => { if (e.target.id === 'sheet') closeSheet(); };
  $('#selLock').onchange = async e => { autoLockSec = parseInt(e.target.value, 10); await dbPut('meta', autoLockSec, 'autolock'); };
  $('#btnChgPw').onclick = () => {
    sheet(`<h3>Đổi mật khẩu kho</h3>
      <input id="o" class="fld" type="password" placeholder="Mật khẩu hiện tại">
      <input id="n1" class="fld" type="password" placeholder="Mật khẩu mới (≥ 6 ký tự)">
      <input id="n2" class="fld" type="password" placeholder="Nhập lại mật khẩu mới">
      <div id="cm" class="msg"></div>
      <button class="btn" id="go">Đổi mật khẩu</button>
      <button class="btn ghost" id="no">Huỷ</button>`);
    $('#no').onclick = closeSheet;
    $('#go').onclick = async () => {
      const cm = $('#cm');
      if ($('#n1').value.length < 6) return cm.textContent = 'Mật khẩu mới quá ngắn.';
      if ($('#n1').value !== $('#n2').value) return cm.textContent = 'Hai lần nhập không giống nhau.';
      cm.textContent = 'Đang đổi…';
      try { await changePw($('#o').value, $('#n1').value); closeSheet(); alert('Đã đổi mật khẩu. Bản sao lưu cũ vẫn dùng mật khẩu cũ.'); }
      catch (e) { cm.textContent = 'Mật khẩu hiện tại không đúng.'; }
    };
  };
  $('#btnExport').onclick = async () => {
    if (!items.length) return alert('Kho đang trống.');
    try { await exportBackup(); } catch (e) { prog(false); alert('Lỗi xuất sao lưu: ' + e.message); }
  };
  const askRestore = () => { window.__restoreFrom = 'set'; $('#fRestore').click(); };
  $('#btnRestore').onclick = () => {
    if (!confirm('Phục hồi sẽ XOÁ toàn bộ nội dung kho hiện tại và thay bằng bản sao lưu. Tiếp tục?')) return;
    askRestore();
  };
  $('#btnRestoreLock').onclick = () => { window.__restoreFrom = 'lock'; $('#fRestore').click(); };
  $('#fRestore').onchange = e => {
    const f = e.target.files && e.target.files[0]; e.target.value = '';
    if (!f) return;
    sheet(`<h3>Phục hồi bản sao lưu</h3>
      <div style="font-size:13px;color:#93a2c4">${f.name} — ${fmt(f.size)}</div>
      <input id="rp" class="fld" type="password" placeholder="Mật khẩu của bản sao lưu">
      <div id="rm" class="msg"></div>
      <button class="btn" id="rgo">Phục hồi</button>
      <button class="btn ghost" id="rno">Huỷ</button>`);
    $('#rno').onclick = closeSheet;
    $('#rgo').onclick = async () => {
      $('#rm').textContent = 'Đang kiểm tra mật khẩu…';
      try {
        await restoreBackup(f, $('#rp').value);
        closeSheet(); await afterUnlock();
        alert('Đã phục hồi ' + items.length + ' file.');
      } catch (err) {
        prog(false);
        $('#rm').textContent = err.message === 'File không phải bản sao lưu của app.' ? err.message : 'Mật khẩu không đúng hoặc file bị lỗi.';
      }
    };
  };
  $('#btnWipe').onclick = async () => {
    if (!confirm('XOÁ SẠCH toàn bộ kho và mật khẩu? Không thể hoàn tác.')) return;
    if (!confirm('Chắc chắn chứ? Hãy xuất bản sao lưu trước nếu còn cần dữ liệu.')) return;
    await dbClear('items'); await dbClear('chunks'); await dbClear('thumbs'); await dbClear('meta');
    items = []; dek = null;
    thumbUrls.forEach(u => URL.revokeObjectURL(u)); thumbUrls.clear();
    show('scSetup');
  };
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      document.body.classList.add('cover');
      if (dek) {
        clearTimeout(lockTimer);
        if (autoLockSec === 0) lock(); else lockTimer = setTimeout(lock, autoLockSec * 1000);
      }
    } else {
      document.body.classList.remove('cover');
      clearTimeout(lockTimer);
    }
  });
}

/* ================= Khởi động ================= */
(async function init() {
  bind();
  if (!window.isSecureContext || !crypto.subtle) {
    document.body.innerHTML = '<div class="pad" style="color:#f87171">App cần chạy qua HTTPS (ví dụ GitHub Pages) để mã hoá được. Hãy mở app bằng địa chỉ https://…</div>';
    return;
  }
  try { db = await openDb(); } catch (e) {
    document.body.innerHTML = '<div class="pad" style="color:#f87171">Không mở được bộ lưu trữ của máy. Hãy tắt chế độ Riêng tư (Private) của Safari rồi mở lại.</div>';
    return;
  }
  const v = await dbGet('meta', 'vault');
  show(v ? 'scLock' : 'scSetup');
  if ('serviceWorker' in navigator) {
    try { await navigator.serviceWorker.register('./sw.js'); } catch (e) {}
  }
})();
