import { state } from './state.js';
import { $, $$, esc } from './utils.js';

function triggerDownload(url, { newTab = false } = {}) {
  const a = document.createElement('a');
  a.href = url;
  a.rel = 'noopener';
  if (newTab) {
    a.target = '_blank';
  } else {
    a.download = '';
  }
  document.body.appendChild(a);
  a.click();
  a.remove();
}

export function openExport(convId = null) {
  $('#exportPanel').style.display = 'flex';
  const body = $('#exportBody');

  let scopeName = '全部账号';
  let scopeQ = '';
  if (convId) {
    const conv = state.convs.find(c => c.id === convId) || state.curConv;
    scopeName = conv ? conv.title : `会话 #${convId}`;
    scopeQ = `conv_id=${convId}`;
  } else if (state.accountId !== null) {
    const acct = state.accounts.find(a => a.id === state.accountId);
    scopeName = acct ? (acct.alias || acct.key) : `账号 #${state.accountId}`;
    scopeQ = `account_id=${state.accountId}`;
  }

  const apiPath = convId ? '/api/export/conv' : '/api/export/all';
  const joiner = scopeQ ? '&' : '';

  const row = (label, desc, fmt, extra = '') => `
    <div class="exp-row">
      <div class="exp-meta">
        <div class="exp-name">${esc(label)}</div>
        <div class="exp-desc">${esc(desc)}</div>
      </div>
      <button class="exp-btn" data-fmt="${esc(fmt)}" data-extra="${esc(extra)}">下载</button>
    </div>`;

  body.innerHTML = `
    <div class="exp-scope">导出范围：<b>${esc(scopeName)}</b></div>
    ${row('离线 ZIP 完整归档包（推荐）', '包含目录页 + 聊天 HTML + 独立媒体文件夹，解压后任意浏览器离线查看', 'zip')}
    ${row('HTML 网页', '单文件、带样式，浏览器可「打印 → 另存为 PDF」', 'html')}
    ${row('HTML（内嵌图片 base64）', '所有图片直接编码进单文件 HTML，彻底独立无需额外媒体目录', 'html', 'inline_media=1')}
    ${row('CSV 表格', '带 UTF-8 BOM，Excel / WPS 直接打开不乱码', 'csv')}
    ${row('纯文本 TXT', '最通用的按日分段流水格式', 'txt')}
    ${convId ? '' : `<div class="exp-scope" style="margin-top:16px">
      另可导出 <a href="/api/export/manifest" download style="color:var(--link)">会话清单 JSON</a>（便于批量核对）。
    </div>`}`;

  $$('.exp-btn', body).forEach(b => {
    b.addEventListener('click', () => {
      const fmt = b.dataset.fmt;
      const extra = b.dataset.extra ? `&${b.dataset.extra}` : '';
      if (fmt === 'zip') {
        triggerDownload(`/api/export/zip${scopeQ ? '?' + scopeQ : ''}`);
      } else {
        triggerDownload(`${apiPath}?${scopeQ}${joiner}fmt=${fmt}${extra}`, { newTab: fmt === 'html' });
      }
      b.textContent = '已开始';
      setTimeout(() => { b.textContent = '下载'; }, 1600);
    });
  });
}
