import { api } from './api.js';
import { MAX_DOM_MSGS, state } from './state.js';
import { $, $$, avatarHTML, dayKey, esc, escRe, fmtBytes, fmtDay, linkify, safeUrl } from './utils.js';
import { openLightbox } from './lightbox.js';
import { renderConvs } from './sidebar.js';

let findInput = '';
let findTimer = null;

export function resetChat() {
  state.currentConvId = null;
  state.curConv = null;
  state.chatTypeFilter = '';
  state.descStart = 0;
  state.descEnd = 0;
  state.hasOlder = false;
  state.hasNewer = false;
  state.msgTotal = 0;
  $('#emptyState').style.display = 'flex';
  $('#chatHeader').style.display = 'none';
  if ($('#chatTypeBar')) $('#chatTypeBar').style.display = 'none';
  $('#findBar').style.display = 'none';
  $('#msgList').innerHTML = '';
  $('#loadOlder').style.display = 'none';
  $('#loadNewer').style.display = 'none';
  $('#jumpToday').classList.remove('show');
  $('#dayDivider').style.display = 'none';
}

export async function openConv(convId, syncFinderCb = null) {
  state.currentConvId = convId;
  state.curConv = state.convs.find(c => c.id === convId) || { id: convId, title: `会话 #${convId}`, msg_count: 0 };
  state.chatTypeFilter = '';
  renderConvs();
  const appEl = $('#app');
  if (appEl) appEl.classList.add('in-chat');
  $('#emptyState').style.display = 'none';
  $('#chatHeader').style.display = 'flex';
  if ($('#chatTypeBar')) {
    $('#chatTypeBar').style.display = 'flex';
    $$('#chatTypeBar .type-chip').forEach(b =>
      b.classList.toggle('active', (b.dataset.type || '') === '')
    );
  }
  paintHeader();
  if (syncFinderCb) syncFinderCb();
  await loadLatestWindow();
}

export function paintHeader() {
  const c = state.curConv;
  if (!c) return;
  const avHost = $('#chatAvatar');
  if (avHost) {
    avHost.innerHTML = avatarHTML(c.title, 'avatar sm', c.username);
  }
  $('#chatTitle').textContent = c.title;
  const span = c.start_ts && c.end_ts
    ? ` · ${dayKey(c.start_ts)} ~ ${dayKey(c.end_ts)}`
    : '';
  $('#chatSub').textContent = `${(state.msgTotal || c.msg_count || 0).toLocaleString()} 条消息${span}`;
}

function buildMsgQuery(offsetDesc, limit) {
  const qs = new URLSearchParams({
    conv_id: String(state.currentConvId),
    offset: String(offsetDesc),
    limit: String(limit),
    order: 'desc',
  });
  if (state.chatTypeFilter) qs.set('type', state.chatTypeFilter);
  return `/api/messages?${qs.toString()}`;
}

let winReqId = 0;
let incomingBusy = false;

export async function loadLatestWindow() {
  if (!state.currentConvId) return;
  const reqId = ++winReqId;
  state.loadingWindow = true;
  const convId = state.currentConvId;
  $('#msgList').innerHTML = '<div class="hint">加载消息中…</div>';
  try {
    const d = await api(buildMsgQuery(0, state.pageSize));
    if (reqId !== winReqId || state.currentConvId !== convId) return;
    if (d.conversation) state.curConv = { ...state.curConv, ...d.conversation };
    state.msgTotal = d.total || 0;
    paintHeader();
    const asc = d.items || [];
    state.descStart = 0;
    state.descEnd = asc.length;
    state.hasNewer = Boolean(d.has_newer);
    state.hasOlder = Boolean(d.has_older);
    renderWindow(asc);
    scrollToBottom(false);
    updateScrollUI();
  } catch (err) {
    if (reqId !== winReqId || state.currentConvId !== convId) return;
    $('#msgList').innerHTML = `<div class="hint">加载失败：${esc(err.message)}</div>`;
  } finally {
    if (reqId === winReqId) state.loadingWindow = false;
  }
}

export async function loadOlder(silent = false) {
  if (!state.currentConvId || state.loadingWindow || !state.hasOlder) return;
  const reqId = winReqId;
  const convId = state.currentConvId;
  const filterType = state.chatTypeFilter || '';
  state.loadingWindow = true;
  const sc = $('#msgScroller');
  const prevH = sc.scrollHeight;
  const prevTop = sc.scrollTop;
  try {
    const d = await api(buildMsgQuery(state.descEnd, state.pageSize));
    if (reqId !== winReqId || state.currentConvId !== convId || (state.chatTypeFilter || '') !== filterType) return;
    const olderAsc = d.items || [];
    if (!olderAsc.length) {
      state.hasOlder = false;
      updateScrollUI();
      return;
    }
    state.descEnd += olderAsc.length;
    state.hasOlder = Boolean(d.has_older);

    const list = $('#msgList');
    const firstSep = list.querySelector('.day-sep');
    const firstDay = firstSep ? firstSep.dataset.day : null;
    const frag = buildFrag(olderAsc);
    const newLastDay = dayKey(olderAsc[olderAsc.length - 1].ts);
    if (firstSep && firstDay === newLastDay) {
      firstSep.remove();
    }
    list.insertBefore(frag, list.firstChild);
    trimWindowFromBottom();
    sc.scrollTop = sc.scrollHeight - prevH + prevTop;
    updateScrollUI();
    if (!silent) updateDayDivider();
  } finally {
    if (reqId === winReqId) state.loadingWindow = false;
  }
}

export async function loadNewer() {
  if (!state.currentConvId || state.loadingWindow || !state.hasNewer) return;
  const reqId = winReqId;
  const convId = state.currentConvId;
  const filterType = state.chatTypeFilter || '';
  state.loadingWindow = true;
  const sc = $('#msgScroller');
  const prevTop = sc.scrollTop;
  try {
    const nextStart = Math.max(0, state.descStart - state.pageSize);
    const count = state.descStart - nextStart;
    if (count <= 0) {
      state.hasNewer = false;
      updateScrollUI();
      return;
    }
    const d = await api(buildMsgQuery(nextStart, count));
    if (reqId !== winReqId || state.currentConvId !== convId || (state.chatTypeFilter || '') !== filterType) return;
    const newerAsc = d.items || [];
    state.descStart = nextStart;
    state.hasNewer = Boolean(d.has_newer);

    const list = $('#msgList');
    const existingDays = new Set($$('.day-sep', list).map(x => x.dataset.day));
    const frag = buildFrag(newerAsc, existingDays);
    list.appendChild(frag);
    const beforeTrimH = list.scrollHeight;
    trimWindowFromTop();
    const trimmedH = Math.max(0, beforeTrimH - list.scrollHeight);
    sc.scrollTop = Math.max(0, prevTop - trimmedH);
    updateScrollUI();
    updateDayDivider();
  } finally {
    if (reqId === winReqId) state.loadingWindow = false;
  }
}

export async function jumpToWindow(loc, targetMid = 0) {
  if (!state.currentConvId) return;
  const reqId = ++winReqId;
  state.loadingWindow = true;
  const convId = state.currentConvId;
  const total = loc.total || state.msgTotal || 0;
  const off = Math.max(0, total - 1 - Number(loc.index || 0));
  const half = Math.floor(state.pageSize / 2);
  const start = Math.max(0, off - half);
  const limit = state.pageSize;
  $('#msgList').innerHTML = '<div class="hint">定位中…</div>';
  try {
    const d = await api(buildMsgQuery(start, limit));
    if (reqId !== winReqId || state.currentConvId !== convId) return;
    const asc = d.items || [];
    state.msgTotal = d.total || total;
    state.descStart = start;
    state.descEnd = start + asc.length;
    state.hasNewer = Boolean(d.has_newer);
    state.hasOlder = Boolean(d.has_older);
    renderWindow(asc);
    updateScrollUI();
    const el = targetMid ? $(`#m-${targetMid}`) : $('#msgList .msg');
    if (el) {
      el.scrollIntoView({ block: 'center' });
      el.classList.add('flash');
      setTimeout(() => el.classList.remove('flash'), 2000);
    }
    updateDayDivider();
  } finally {
    if (reqId === winReqId) state.loadingWindow = false;
  }
}

export async function jumpToMsg(mid, ts = 0) {
  if (!state.currentConvId) return;
  const existing = $(`#m-${mid}`);
  if (existing) {
    existing.scrollIntoView({ block: 'center' });
    existing.classList.add('flash');
    setTimeout(() => existing.classList.remove('flash'), 2000);
    return;
  }
  if (state.chatTypeFilter) {
    state.chatTypeFilter = '';
    $$('#chatTypeBar .type-chip').forEach(b =>
      b.classList.toggle('active', (b.dataset.type || '') === '')
    );
  }
  const loc = await api(`/api/locate?conv_id=${state.currentConvId}&msg_id=${mid}${ts ? `&ts=${ts}` : ''}`);
  if (!loc.found) return;
  await jumpToWindow(loc, mid);
}

export async function appendIncomingLatest() {
  if (incomingBusy || !state.currentConvId || state.hasNewer || state.loadingWindow || state.chatTypeFilter) return;
  incomingBusy = true;
  const convId = state.currentConvId;
  try {
    const list = $('#msgList');
    const existingIds = new Set($$('.msg', list).map(x => Number(x.dataset.id)));
    const d = await api(`/api/messages?conv_id=${convId}&offset=0&limit=30&order=desc`);
    if (state.currentConvId !== convId || state.hasNewer || state.chatTypeFilter) return;
    const asc = (d.items || []).filter(m => !existingIds.has(m.id) && !$(`#m-${m.id}`, list));
    if (!asc.length) return;
    const sc = $('#msgScroller');
    const nearBottom = sc.scrollHeight - sc.scrollTop - sc.clientHeight < 140;
    state.msgTotal = d.total || state.msgTotal;
    state.descEnd += asc.length;
    paintHeader();
    const existingDays = new Set($$('.day-sep', list).map(x => x.dataset.day));
    list.appendChild(buildFrag(asc, existingDays));
    trimWindowFromTop();
    if (nearBottom) scrollToBottom(true);
  } finally {
    incomingBusy = false;
  }
}

export function initChatTypeBar() {
  const bar = $('#chatTypeBar');
  if (!bar) return;
  $$('.type-chip', bar).forEach(btn => {
    btn.addEventListener('click', async () => {
      const next = btn.dataset.type || '';
      if (state.chatTypeFilter === next) return;
      state.chatTypeFilter = next;
      $$('.type-chip', bar).forEach(b =>
        b.classList.toggle('active', (b.dataset.type || '') === next)
      );
      await loadLatestWindow();
    });
  });
}

function renderWindow(asc) {
  const list = $('#msgList');
  list.innerHTML = '';
  if (!asc.length) {
    list.innerHTML = '<div class="hint">暂无符合条件的消息</div>';
    return;
  }
  list.appendChild(buildFrag(asc));
  updateDayDivider();
}

function buildFrag(asc, existingDays = new Set()) {
  const frag = document.createDocumentFragment();
  let curDay = null;
  for (const m of asc) {
    const dk = dayKey(m.ts);
    if (dk !== curDay && !existingDays.has(dk)) {
      curDay = dk;
      existingDays.add(dk);
      const sep = document.createElement('div');
      sep.className = 'day-sep';
      sep.dataset.day = dk;
      sep.innerHTML = `<span>${esc(fmtDay(dk))}</span>`;
      frag.appendChild(sep);
    }
    frag.appendChild(buildMsg(m));
  }
  return frag;
}

function trimWindowFromBottom() {
  const list = $('#msgList');
  const msgs = $$('.msg', list);
  if (msgs.length <= MAX_DOM_MSGS) return;
  const drop = msgs.length - MAX_DOM_MSGS;
  for (let i = 0; i < drop; i++) {
    msgs[msgs.length - 1 - i].remove();
  }
  pruneOrphanSeps(list);
  state.descStart += drop;
  state.hasNewer = state.descStart > 0;
}

function trimWindowFromTop() {
  const list = $('#msgList');
  const msgs = $$('.msg', list);
  if (msgs.length <= MAX_DOM_MSGS) return;
  const drop = msgs.length - MAX_DOM_MSGS;
  for (let i = 0; i < drop; i++) {
    msgs[i].remove();
  }
  pruneOrphanSeps(list);
  state.descEnd = Math.max(state.descStart, state.descEnd - drop);
  state.hasOlder = state.descEnd < state.msgTotal;
}

function pruneOrphanSeps(list) {
  const nodes = Array.from(list.children);
  for (let i = 0; i < nodes.length; i++) {
    if (!nodes[i].classList.contains('day-sep')) continue;
    const next = nodes[i + 1];
    if (!next || next.classList.contains('day-sep')) nodes[i].remove();
  }
}

function parseQuoteFallback(rawText) {
  const text = String(rawText || '').trim();
  const lines = text.split('\n');
  let qSender = '';
  let qContent = '';
  let reply = '';
  if (lines[0] === '[引用消息]') {
    const bodyLines = [];
    let sepHit = false;
    for (let i = 1; i < lines.length; i++) {
      const ln = lines[i];
      if (!sepHit && ln.startsWith('> ')) {
        const inner = ln.slice(2);
        const colonIdx = inner.indexOf(':');
        if (!qSender && colonIdx > 0 && colonIdx < 24) {
          qSender = inner.slice(0, colonIdx).trim();
          qContent = inner.slice(colonIdx + 1).trim();
        } else {
          qContent = qContent ? `${qContent}\n${inner}` : inner;
        }
      } else {
        sepHit = true;
        bodyLines.push(ln);
      }
    }
    reply = bodyLines.join('\n').trim();
  } else {
    reply = text;
  }
  return { qSender, qContent, reply };
}

function buildQuoteInner(m) {
  const ex = m.extra || {};
  let qSender = ex.quote_sender || '';
  let qContent = ex.quote_content || '';
  let reply = m.content || '';
  if (!qContent && !qSender && reply.includes('[引用消息]')) {
    const parsed = parseQuoteFallback(reply);
    qSender = parsed.qSender;
    qContent = parsed.qContent;
    reply = parsed.reply;
  } else if (reply.startsWith('[引用消息]\n')) {
    const parsed = parseQuoteFallback(reply);
    if (parsed.reply) reply = parsed.reply;
  }
  const quoteHead = qSender ? `<div class="quote-sender">${esc(qSender)}</div>` : '';
  const quoteBody = qContent ? `<div class="quote-body">${linkify(qContent)}</div>` : '<div class="quote-body">原消息</div>';
  return `<div class="bubble quote-wrap"><div class="quote-box">${quoteHead}${quoteBody}</div><div class="quote-reply">${linkify(reply)}</div></div>`;
}

function buildFileInner(m) {
  const ex = m.extra || {};
  const fname = ex.filename || (m.content || '').replace(/^\[文件\]\s*/i, '').trim() || '未命名文件';
  const sz = ex.size ? fmtBytes(ex.size) : '';
  const ext = (ex.ext || (fname.includes('.') ? fname.split('.').pop() : 'FILE')).toUpperCase().slice(0, 4);
  const url = safeUrl(m.media_path);
  return `
    <div class="bubble file-card">
      <div class="file-ic">${esc(ext)}</div>
      <div class="file-meta">
        <div class="file-name">${esc(fname)}</div>
        <div class="file-sub">${sz ? esc(sz) + ' · ' : ''}${url ? '已本地归档' : '<span class="file-expired">本地未留存 / 微信已过期</span>'}</div>
      </div>
      ${url ? `<a class="btn-mini primary" href="${esc(url)}" download="${esc(fname)}" onclick="event.stopPropagation()">下载</a>` : ''}
    </div>`;
}

function buildLinkInner(m) {
  const ex = m.extra || {};
  const title = ex.title || (m.content || '').replace(/^\[链接\]\s*/i, '').trim() || '网页链接';
  const des = ex.des || '';
  const src = ex.source || '';
  const href = safeUrl(ex.url);
  const tag = m.type === 'miniprogram'
    ? '小程序'
    : (m.type === 'channels' ? '视频号' : (m.type === 'chat_history' ? '聊天记录' : '分享链接'));
  const badge = src ? `${tag} · ${src}` : tag;
  const ic = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>';
  const body = `
    <div class="link-badge">${ic}<span>${esc(badge)}</span></div>
    <div class="link-title">${esc(title)}</div>
    ${des ? `<div class="link-des">${esc(des)}</div>` : ''}`;
  if (href) {
    return `<a class="bubble link-card" href="${esc(href)}" target="_blank" rel="noopener noreferrer">${body}</a>`;
  }
  return `<div class="bubble link-card">${body}</div>`;
}

function buildMsg(m) {
  const el = document.createElement('div');
  el.id = `m-${m.id}`;
  el.dataset.id = m.id;
  el.dataset.day = dayKey(m.ts);

  if (m.type === 'system') {
    el.className = 'msg sys';
    el.innerHTML = `<div class="sys-pill">${linkify(m.content || '系统消息')}</div>`;
    return el;
  }

  el.className = 'msg ' + (m.is_self ? 'me' : 'other');
  const av = avatarHTML(
    m.sender,
    m.is_self ? 'avatar me-avatar' : 'avatar',
    m.sender_username || m.sender
  );
  const name = `<div class="sender">${esc(m.sender)} <span class="msg-time">${esc(fmtTimeLabel(m.ts))}</span></div>`;
  const ex = m.extra || {};

  let inner = '';
  if (m.type === 'quote') {
    inner = buildQuoteInner(m);
  } else if (m.type === 'image') {
    const thumb = safeUrl(m.media_path || m.media_full_path);
    const full = safeUrl(m.media_full_path);
    if (thumb) {
      inner = `<div class="media-wrap">${full ? '<span class="hd-tag">原图</span>' : ''}<img class="msg-img" src="${esc(thumb)}" data-full="${esc(full)}" alt="图片" loading="lazy"></div>`;
    } else {
      inner = `<div class="bubble placeholder">[图片未缓存]</div>`;
    }
  } else if (m.type === 'emoji') {
    const p = safeUrl(m.media_path);
    if (p) {
      inner = `<img class="msg-emoji" src="${esc(p)}" alt="表情" loading="lazy">`;
    } else {
      inner = `<div class="bubble emoji-fallback">${linkify(m.content || '[表情包]')}</div>`;
    }
  } else if (m.type === 'video') {
    const p = safeUrl(m.media_path);
    inner = p
      ? `<video class="msg-video" controls preload="metadata" src="${esc(p)}"></video>`
      : `<div class="bubble placeholder">[视频未缓存]</div>`;
  } else if (m.type === 'voice') {
    const p = safeUrl(m.media_path);
    const micIc = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" y1="19" x2="12" y2="22"/></svg>';
    inner = p
      ? `<div class="bubble voice-card">${micIc}<audio controls preload="none" src="${esc(p)}"></audio></div>`
      : `<div class="bubble voice-card">${micIc}<span>${esc(m.content || '[语音消息]')}</span></div>`;
  } else if (m.type === 'file') {
    inner = buildFileInner(m);
  } else if (m.type === 'link' || m.type === 'miniprogram' || m.type === 'channels' || m.type === 'chat_history') {
    inner = buildLinkInner(m);
  } else if (m.type === 'location') {
    const poi = ex.poiname || '位置分享';
    const lbl = ex.label || m.content || '';
    const pinIc = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z"/><circle cx="12" cy="10" r="3"/></svg>';
    inner = `<div class="bubble loc-card"><div class="loc-title">${pinIc}<span>${esc(poi)}</span></div>${lbl && lbl !== poi ? `<div class="loc-sub">${esc(lbl)}</div>` : ''}</div>`;
  } else if (m.type === 'card') {
    const nick = ex.nickname || m.content || '个人名片';
    const sub = ex.alias || ex.username || '';
    const userIc = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>';
    inner = `<div class="bubble contact-card"><div class="card-tag">${userIc}<span>个人名片</span></div><div class="card-name">${esc(nick)}</div>${sub ? `<div class="card-sub">${esc(sub)}</div>` : ''}</div>`;
  } else if (m.type === 'transfer' || m.type === 'redpacket') {
    const isRed = m.type === 'redpacket';
    const amt = ex.amount ? `¥${esc(ex.amount)}` : '';
    const desc = ex.des || ex.title || m.content || (isRed ? '微信红包' : '微信转账');
    const payIc = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="5" width="20" height="14" rx="2"/><line x1="2" y1="10" x2="22" y2="10"/></svg>';
    inner = `<div class="bubble pay-card ${isRed ? 'redpacket' : ''}"><div class="pay-ic">${payIc}</div><div><div class="pay-title">${isRed ? '微信红包' : '微信转账'} ${amt}</div><div class="pay-desc">${esc(desc)}</div></div></div>`;
  } else {
    inner = `<div class="bubble">${linkify(m.content || '')}</div>`;
  }

  el.innerHTML = `${av}<div class="body">${name}${inner}</div>`;
  el.querySelectorAll('.msg-img').forEach(img => {
    img.addEventListener('click', () => openLightbox(img.src, img.dataset.full || ''));
  });
  return el;
}

function fmtTimeLabel(ts) {
  if (!ts) return '';
  const d = new Date(ts * 1000);
  const p = n => String(n).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}`;
}

export function scrollToBottom(smooth = true) {
  const sc = $('#msgScroller');
  sc.scrollTo({ top: sc.scrollHeight, behavior: smooth ? 'smooth' : 'auto' });
}

export function scrollToTop() {
  const sc = $('#msgScroller');
  sc.scrollTo({ top: 0, behavior: 'smooth' });
}

function updateScrollUI() {
  $('#loadOlder').style.display = state.hasOlder ? 'block' : 'none';
  $('#loadNewer').style.display = state.hasNewer ? 'block' : 'none';
  const sc = $('#msgScroller');
  const distFromBottom = sc.scrollHeight - sc.scrollTop - sc.clientHeight;
  $('#jumpToday').classList.toggle('show', state.hasNewer || distFromBottom > 600);
}

export function onChatScroll() {
  const sc = $('#msgScroller');
  if (!state.currentConvId || state.loadingWindow) {
    updateDayDivider();
    return;
  }
  if (sc.scrollTop < 120 && state.hasOlder) {
    loadOlder(true);
  } else if (sc.scrollHeight - sc.scrollTop - sc.clientHeight < 120 && state.hasNewer) {
    loadNewer();
  }
  updateScrollUI();
  updateDayDivider(true);
}

let dayHideTimer = null;

function updateDayDivider(showNow = false) {
  const sc = $('#msgScroller');
  const pill = $('#dayDivider');
  if (!sc || !pill) return;
  if (!showNow || sc.scrollTop < 28) {
    pill.style.display = 'none';
    return;
  }
  const msgs = $$('.msg[data-day]', sc);
  if (!msgs.length) {
    pill.style.display = 'none';
    return;
  }
  const topEdge = sc.getBoundingClientRect().top + 18;
  let activeDay = msgs[0].dataset.day;
  for (const m of msgs) {
    const r = m.getBoundingClientRect();
    if (r.top <= topEdge) activeDay = m.dataset.day;
    else break;
  }
  pill.textContent = fmtDay(activeDay);
  pill.style.display = activeDay ? 'block' : 'none';
  clearTimeout(dayHideTimer);
  dayHideTimer = setTimeout(() => {
    if (pill) pill.style.display = 'none';
  }, 1100);
}

export function updateFindBar(kw) {
  findInput = (kw || '').trim();
  clearTimeout(findTimer);
  findTimer = setTimeout(() => highlightFindMatches(), 120);
}

function highlightFindMatches() {
  const list = $('#msgList');
  $$('.find-hit', list).forEach(s => {
    const parent = s.parentNode;
    if (!parent) return;
    parent.replaceChild(document.createTextNode(s.textContent), s);
    parent.normalize();
  });
  state.findMatches = [];
  state.findIdx = -1;
  if (!findInput) {
    $('#findCount').textContent = '0/0';
    return;
  }
  const re = new RegExp(escRe(findInput), 'gi');
  $$('.bubble', list).forEach(b => {
    const walker = document.createTreeWalker(b, NodeFilter.SHOW_TEXT);
    const nodes = [];
    let n;
    while ((n = walker.nextNode())) nodes.push(n);
    for (const tn of nodes) {
      if (!tn.nodeValue || !re.test(tn.nodeValue)) continue;
      re.lastIndex = 0;
      const frag = document.createDocumentFragment();
      let last = 0;
      let m;
      const val = tn.nodeValue;
      while ((m = re.exec(val))) {
        if (m.index > last) frag.appendChild(document.createTextNode(val.slice(last, m.index)));
        const span = document.createElement('span');
        span.className = 'find-hit';
        span.textContent = m[0];
        frag.appendChild(span);
        state.findMatches.push(span);
        last = m.index + m[0].length;
        if (m[0].length === 0) break;
      }
      if (last < val.length) frag.appendChild(document.createTextNode(val.slice(last)));
      tn.parentNode.replaceChild(frag, tn);
    }
  });
  if (state.findMatches.length) {
    focusMatch(0);
  } else {
    $('#findCount').textContent = '0/0';
  }
}

export function focusMatch(i) {
  if (!state.findMatches.length) {
    $('#findCount').textContent = '0/0';
    return;
  }
  state.findMatches.forEach(s => s.classList.remove('cur'));
  const idx = ((i % state.findMatches.length) + state.findMatches.length) % state.findMatches.length;
  state.findIdx = idx;
  const el = state.findMatches[idx];
  el.classList.add('cur');
  el.scrollIntoView({ block: 'center', behavior: 'smooth' });
  $('#findCount').textContent = `${idx + 1}/${state.findMatches.length}`;
}
