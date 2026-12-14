import { api } from './api.js';
import { state } from './state.js';
import { $, $$, esc, fmtBytes, fmtTime, safeUrl } from './utils.js';
import { openLightbox } from './lightbox.js';
import { jumpToMsg, openConv } from './chat.js';

let galleryOffset = 0;
let galleryItems = [];
let galleryReqId = 0;
let galleryHasMore = false;

export function setGalleryMode(open) {
  state.activeNav = open ? 'gallery' : 'chat';
  const appEl = $('#app');
  if (appEl) appEl.classList.toggle('in-chat', Boolean(open || state.currentConvId));
  const chatView = $('#chatView');
  const galView = $('#galleryView');
  const railChat = $('#navChat');
  const railGal = $('#btnGallery');
  if (railChat) railChat.classList.toggle('active', !open);
  if (railGal) railGal.classList.toggle('active', open);
  $$('#mobileNav .mnav-item').forEach(b => {
    if (b.dataset.target === 'navChat') b.classList.toggle('active', !open);
    if (b.dataset.target === 'btnGallery') b.classList.toggle('active', open);
  });
  if (chatView) chatView.style.display = open ? 'none' : 'flex';
  if (galView) galView.style.display = open ? 'flex' : 'none';
  if (open) loadGallery(true);
}

function updateGalleryTitle() {
  const sub = $('#gallerySub');
  if (!sub) return;
  if (state.curConv) {
    sub.textContent = `当前会话：${state.curConv.title}`;
  } else if (state.accountId !== null) {
    const a = state.accounts.find(x => x.id === state.accountId);
    sub.textContent = `当前账号：${(a && (a.alias || a.key)) || '全部'}`;
  } else {
    sub.textContent = '全部已归档图片、视频与文件';
  }
}

export async function loadGallery(reset = true) {
  const body = $('#galleryBody');
  if (!body) return;
  const reqId = ++galleryReqId;
  if (reset) {
    galleryOffset = 0;
    galleryItems = [];
    galleryHasMore = false;
    body.innerHTML = '<div class="hint">正在整理媒体与文件…</div>';
  }
  updateGalleryTitle();
  $$('.gal-tab', $('#galleryView')).forEach(b =>
    b.classList.toggle('active', b.dataset.kind === state.galleryKind)
  );

  try {
    const qs = new URLSearchParams({
      kind: state.galleryKind,
      limit: '90',
      offset: String(galleryOffset),
    });
    if (state.currentConvId) qs.set('conv_id', String(state.currentConvId));
    else if (state.accountId !== null) qs.set('account_id', String(state.accountId));
    const d = await api('/api/media/gallery?' + qs.toString());
    if (reqId !== galleryReqId) return;
    const items = d.items || [];
    galleryItems = reset ? items : galleryItems.concat(items);
    galleryOffset += items.length;
    galleryHasMore = Boolean(d.has_more);
    renderGallery();
  } catch (err) {
    if (reqId !== galleryReqId) return;
    body.innerHTML = `<div class="hint">加载失败：${esc(err.message)}</div>`;
  }
}

function renderGallery() {
  const body = $('#galleryBody');
  const moreBtn = $('#galleryMore');
  if (!galleryItems.length) {
    body.innerHTML = '<div class="hint">当前范围暂无此类记录</div>';
    if (moreBtn) moreBtn.style.display = 'none';
    return;
  }

  if (state.galleryKind === 'file') {
    body.innerHTML = `<div class="gal-files">${galleryItems.map(item => {
      const ex = item.extra || {};
      const fname = ex.filename || item.content || '未命名文件';
      const sz = ex.size ? fmtBytes(ex.size) : '';
      const hasFile = Boolean(item.media_path);
      return `
        <div class="gal-file-row" data-mid="${item.id}" data-cid="${item.conv_id}" data-ts="${item.ts || 0}">
          <div class="gal-file-ic">${esc((ex.ext || 'FILE').toUpperCase().slice(0, 4))}</div>
          <div class="gal-file-meta">
            <div class="gal-file-name">${esc(fname)}</div>
            <div class="gal-file-sub">${esc(item.conv_title || '')} · ${esc(item.sender || '')} · ${esc(fmtTime(item.ts, false))}${sz ? ' · ' + esc(sz) : ''}</div>
          </div>
          <div class="gal-file-acts">
            ${hasFile && safeUrl(item.media_path)
              ? `<a class="btn-mini primary" href="${esc(safeUrl(item.media_path))}" download="${esc(fname)}" onclick="event.stopPropagation()">下载</a>`
              : '<span class="file-expired">本地未留存</span>'}
            <button class="btn-mini gal-locate" data-mid="${item.id}" data-cid="${item.conv_id}" data-ts="${item.ts || 0}">定位</button>
          </div>
        </div>`;
    }).join('')}</div>`;
  } else {
    body.innerHTML = `<div class="gal-grid">${galleryItems.map(item => {
      const thumb = safeUrl(item.media_path || item.media_full_path || '');
      const full = safeUrl(item.media_full_path || item.media_path || '');
      const isVid = state.galleryKind === 'video';
      return `
        <div class="gal-card" data-mid="${item.id}" data-cid="${item.conv_id}" data-ts="${item.ts || 0}" data-src="${esc(thumb)}" data-full="${esc(full)}" data-kind="${isVid ? 'video' : 'image'}">
          ${isVid
            ? `<div class="gal-vid-thumb"><video src="${esc(thumb)}" preload="metadata" muted></video><span class="gal-vid-badge">▶ 视频</span></div>`
            : `<img src="${esc(thumb)}" alt="" loading="lazy" decoding="async">`}
          ${(!isVid && item.media_full_path) ? '<span class="gal-hd">原图</span>' : ''}
          <button class="gal-jump" title="回到聊天上下文" data-mid="${item.id}" data-cid="${item.conv_id}" data-ts="${item.ts || 0}">定位</button>
          <div class="gal-cap">${esc(item.conv_title || '')} · ${esc(fmtTime(item.ts))}</div>
        </div>`;
    }).join('')}</div>`;
  }

  if (moreBtn) moreBtn.style.display = galleryHasMore ? 'inline-flex' : 'none';

  $$('.gal-card', body).forEach(el => {
    el.addEventListener('click', e => {
      if (e.target && e.target.closest && e.target.closest('.gal-jump')) return;
      if (el.dataset.kind === 'image') {
        openLightbox(el.dataset.src, el.dataset.full);
      } else if (safeUrl(el.dataset.src)) {
        window.open(safeUrl(el.dataset.src), '_blank', 'noopener');
      }
    });
  });

  $$('.gal-jump, .gal-locate', body).forEach(btn => {
    btn.addEventListener('click', async e => {
      e.stopPropagation();
      const cid = Number(btn.dataset.cid);
      const mid = Number(btn.dataset.mid);
      const ts = Number(btn.dataset.ts || 0);
      setGalleryMode(false);
      if (cid && cid !== state.currentConvId) {
        await openConv(cid);
      }
      await jumpToMsg(mid, ts);
    });
  });
}

export function initGalleryUI() {
  const view = $('#galleryView');
  if (!view) return;
  $$('.gal-tab', view).forEach(btn => {
    btn.addEventListener('click', () => {
      state.galleryKind = btn.dataset.kind || 'image';
      loadGallery(true);
    });
  });
  const moreBtn = $('#galleryMore');
  if (moreBtn) moreBtn.addEventListener('click', () => loadGallery(false));
  const backBtn = $('#galleryBack');
  if (backBtn) backBtn.addEventListener('click', () => setGalleryMode(false));
}
