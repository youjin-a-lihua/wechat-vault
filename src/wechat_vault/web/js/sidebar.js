import { api } from './api.js';
import { state } from './state.js';
import { $, $$, avatarHTML, esc, fmtTime, initial } from './utils.js';

let onSelectConv = null;
let onAccountChange = null;
let onGroupFilterChange = null;

export function initSidebar(cbs) {
  onSelectConv = cbs.onSelectConv;
  onAccountChange = cbs.onAccountChange;
  onGroupFilterChange = cbs.onGroupFilterChange;

  $$('#groupChips .gf-chip').forEach(btn => {
    btn.addEventListener('click', async () => {
      state.groupFilter = btn.dataset.group || '';
      $$('#groupChips .gf-chip').forEach(b =>
        b.classList.toggle('active', (b.dataset.group || '') === state.groupFilter)
      );
      if (onGroupFilterChange) await onGroupFilterChange();
      else await loadConvs();
    });
  });
}

export async function loadAccounts() {
  const [acctsRes, idxRes] = await Promise.all([
    api('/api/accounts').catch(() => ({ items: [] })),
    api('/api/avatars/index').catch(() => ({ keys: [] })),
  ]);
  state.accounts = acctsRes.items || [];
  state.avatarKeys = new Set(idxRes.keys || []);
  if (state.accounts.length === 1) {
    state.accountId = state.accounts[0].id;
  } else if (
    state.accountId !== null
    && !state.accounts.some(a => a.id === state.accountId)
  ) {
    state.accountId = null;
  }
  renderAccountSwitcher();
}

export function renderAccountSwitcher() {
  const nameEl = $('#acctName');
  const subEl = $('#acctSub');
  const avEl = $('#acctAvatar');
  const menuEl = $('#acctMenu');
  if (!nameEl || !subEl || !avEl || !menuEl) return;

  const totalMsgs = state.accounts.reduce((s, a) => s + (a.msg_count || 0), 0);
  const current = state.accountId === null
    ? null
    : state.accounts.find(a => a.id === state.accountId);

  if (!state.accounts.length) {
    nameEl.textContent = '暂无账号';
    subEl.textContent = '请先导入聊天记录';
    avEl.textContent = '微';
  } else if (!current) {
    nameEl.textContent = '全部账号';
    subEl.textContent = `${state.accounts.length} 个账号 · ${totalMsgs.toLocaleString()} 条`;
    avEl.textContent = '全';
  } else {
    const label = current.alias || current.wxid || current.key;
    nameEl.textContent = label;
    subEl.textContent = `${(current.conv_count || 0).toLocaleString()} 个会话 · ${(current.msg_count || 0).toLocaleString()} 条`;
    avEl.innerHTML = '';
    const uname = current.wxid || current.key || '';
    if (uname && state.avatarKeys.has(uname)) {
      avEl.innerHTML = `${esc(initial(label))}<img src="/api/avatar?username=${encodeURIComponent(uname)}&name=${encodeURIComponent(label)}" alt="" onerror="this.remove()">`;
    } else {
      avEl.textContent = initial(label);
    }
  }

  const rows = [];
  if (state.accounts.length > 1) {
    rows.push(
      `<div class="acct-opt ${state.accountId === null ? 'active' : ''}" data-aid="">`
      + `<div><div>全部账号</div><div class="m">合并浏览全部聊天记录</div></div>`
      + `<span>${totalMsgs.toLocaleString()}</span></div>`
    );
  }
  for (const a of state.accounts) {
    const label = a.alias || a.wxid || a.key;
    rows.push(
      `<div class="acct-opt ${state.accountId === a.id ? 'active' : ''}" data-aid="${a.id}">`
      + `<div><div>${esc(label)}</div><div class="m">${esc(a.wxid || a.key)}</div></div>`
      + `<span>${(a.msg_count || 0).toLocaleString()}</span></div>`
    );
  }
  menuEl.innerHTML = rows.join('') || '<div class="hint" style="padding:12px">暂无已导入账号</div>';

  $$('.acct-opt', menuEl).forEach(el => {
    el.addEventListener('click', async e => {
      e.stopPropagation();
      const raw = el.dataset.aid;
      state.accountId = raw === '' ? null : Number(raw);
      closeAcctMenu();
      renderAccountSwitcher();
      if (onAccountChange) await onAccountChange();
    });
  });
}

export function openAcctMenu() {
  const m = $('#acctPopover') || $('#acctMenu');
  if (m) m.style.display = m.style.display === 'block' ? 'none' : 'block';
}

export function closeAcctMenu() {
  const m = $('#acctPopover') || $('#acctMenu');
  if (m) m.style.display = 'none';
}

export async function loadConvs() {
  const p = new URLSearchParams({ sort: state.sort, limit: '2000' });
  if (state.filter) p.set('q', state.filter);
  if (state.accountId !== null) p.set('account_id', String(state.accountId));
  if (state.groupFilter) p.set('group_filter', state.groupFilter);
  const d = await api('/api/conversations?' + p.toString());
  state.convs = d.items || [];
  renderConvs();
  const status = $('#sbStatus');
  if (status) {
    const scope = state.groupFilter === 'group' ? '群聊 ' : (state.groupFilter === 'dm' ? '私聊 ' : '');
    status.textContent = `${scope}${state.convs.length} 个会话`;
  }
}

export function renderConvs() {
  const el = $('#convList');
  if (!el) return;
  if (!state.convs.length) {
    el.innerHTML = '<div class="hint">没有匹配的会话<br><small>可点顶部「同步」添加微信数据</small></div>';
    return;
  }
  el.innerHTML = state.convs.map(c => {
    const active = c.id === state.currentConvId ? ' active' : '';
    const time = c.end_ts ? fmtTime(c.end_ts) : '';
    const groupTag = c.is_group
      ? '<svg class="conv-grp-ic" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-label="群聊"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>'
      : '';
    const preview = (c.last_preview || '').replace(/\s+/g, ' ').trim();
    return `
      <div class="conv-item${active}" data-id="${c.id}">
        ${avatarHTML(c.title, 'avatar', c.username)}
        <div class="conv-meta">
          <div class="conv-top">
            <span class="conv-name">${groupTag}${esc(c.title)}</span>
            <span class="conv-time">${esc(time)}</span>
          </div>
          <div class="conv-bottom">
            <span class="conv-preview">${esc(preview || '暂无消息预览')}</span>
            <span class="conv-count">${c.msg_count}</span>
          </div>
        </div>
      </div>`;
  }).join('');

  $$('.conv-item', el).forEach(node => {
    node.addEventListener('click', () => {
      const id = Number(node.dataset.id);
      if (onSelectConv) onSelectConv(id);
    });
  });
}
