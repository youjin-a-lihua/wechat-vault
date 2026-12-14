import { api } from './api.js';
import { state } from './state.js';
import { $, $$, esc, escRe, fmtTime, TYPE_ICON } from './utils.js';
import { jumpToMsg, openConv } from './chat.js';

let searchAbort = null;

export function highlightRaw(rawText, kw) {
  const txt = String(rawText ?? '');
  if (!kw) return esc(txt);
  const re = new RegExp(escRe(kw), 'gi');
  let out = '';
  let last = 0;
  let m;
  while ((m = re.exec(txt))) {
    if (m.index > last) out += esc(txt.slice(last, m.index));
    out += `<span class="hit">${esc(m[0])}</span>`;
    last = m.index + m[0].length;
    if (m[0].length === 0) break;
  }
  if (last < txt.length) out += esc(txt.slice(last));
  return out;
}

export function syncFinderUI() {
  $$('#findScope .scope-btn').forEach(b =>
    b.classList.toggle('active', b.dataset.scope === state.findScope));
  $$('#findTypes .chip').forEach(b =>
    b.classList.toggle('active', (b.dataset.type || '') === state.findTypes));
  $('#findFrom').value = state.findFrom;
  $('#findTo').value = state.findTo;
  const convBtn = $('#findScope').querySelector('[data-scope="conv"]');
  if (convBtn) {
    convBtn.disabled = !state.currentConvId;
    convBtn.title = state.currentConvId ? '' : '请先打开一个会话';
  }
  if (!state.currentConvId && state.findScope === 'conv') state.findScope = 'all';
}

export function openSearch() {
  $('#searchPanel').style.display = 'flex';
  syncFinderUI();
  $('#globalSearchInput').focus();
  runFinder(false);
}

function finderQuery(offset = 0, limit = 100) {
  const qs = new URLSearchParams();
  const kw = $('#globalSearchInput').value.trim();
  if (kw) qs.set('q', kw);
  if (state.findTypes) qs.set('types', state.findTypes);
  if (state.findFrom) qs.set('date_from', state.findFrom);
  if (state.findTo) qs.set('date_to', state.findTo);
  if (state.accountId !== null) qs.set('account_id', String(state.accountId));
  if (state.findScope === 'conv' && state.currentConvId) {
    qs.set('conv_id', String(state.currentConvId));
  }
  qs.set('limit', String(limit));
  qs.set('offset', String(offset));
  return qs.toString();
}

export async function runFinder(append = false) {
  const kw = $('#globalSearchInput').value.trim();
  const hasFilter = !!(state.findTypes || state.findFrom || state.findTo);
  const body = $('#gSearchBody');
  if (!kw && !hasFilter) {
    body.innerHTML = '<div class="hint">输入关键词，或选「类型 / 日期」开始查找</div>';
    return;
  }

  if (searchAbort) searchAbort.abort();
  searchAbort = new AbortController();

  if (!append) {
    state.searchOffset = 0;
    state.searchItems = [];
    body.innerHTML = '<div class="hint">查找中…</div>';
  }

  let d;
  try {
    d = await api('/api/search?' + finderQuery(state.searchOffset, 100), {
      signal: searchAbort.signal,
    });
  } catch (err) {
    if (err.name === 'AbortError') return;
    body.innerHTML = `<div class="hint">查找失败：${esc(err.message)}</div>`;
    return;
  }

  state.searchTotal = d.total || 0;
  state.searchItems = append ? [...state.searchItems, ...d.items] : d.items;
  state.searchOffset = state.searchItems.length;

  if (!state.searchTotal) {
    body.innerHTML = '<div class="hint">没有符合条件的聊天记录</div>';
    return;
  }

  const scopeTip = (state.findScope === 'conv' && state.currentConvId)
    ? ' · 仅当前会话'
    : (state.accountId !== null ? ' · 当前账号' : ' · 全部会话');

  const itemsHtml = state.searchItems.map(h => {
    const title = h.conv_title || String(h.conv_id);
    const hl = highlightRaw(h.content || '', kw);
    return `<div class="res-item" data-conv-id="${h.conv_id}" data-mid="${h.id}" data-ts="${h.ts || 0}">
      <div class="res-head">
        <span class="res-conv">${esc(title)}</span>
        <span class="res-time">${esc(fmtTime(h.ts, false))}</span>
      </div>
      <div class="res-text">${hl}</div>
      <div class="res-sender">${esc(h.sender)}${h.is_self ? '（我）' : ''}
        <span class="res-type">${esc(TYPE_ICON[h.type] || '')}</span></div>
    </div>`;
  }).join('');

  const moreBtn = d.has_more
    ? '<div style="text-align:center;margin-top:12px"><button class="lm-btn" id="btnSearchMore">加载更多结果</button></div>'
    : '';

  body.innerHTML =
    `<div class="find-sum">共 <b>${state.searchTotal}</b> 条${scopeTip}（已显示 ${state.searchItems.length} 条）</div>`
    + itemsHtml + moreBtn;

  $$('.res-item', body).forEach(el => {
    el.addEventListener('click', async () => {
      $('#searchPanel').style.display = 'none';
      const targetConvId = Number(el.dataset.convId);
      const mid = Number(el.dataset.mid);
      const ts = Number(el.dataset.ts || 0);
      if (targetConvId !== state.currentConvId) {
        await openConv(targetConvId, syncFinderUI);
      }
      await jumpToMsg(mid, ts);
    });
  });

  const moreEl = $('#btnSearchMore', body);
  if (moreEl) {
    moreEl.addEventListener('click', () => runFinder(true));
  }
}
