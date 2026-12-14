import { api } from './api.js';
import { state } from './state.js';
import { $, esc } from './utils.js';

export async function openStats() {
  $('#statsPanel').style.display = 'flex';
  const body = $('#statsBody');
  body.innerHTML = '<div class="hint">统计中…</div>';
  const qs = [];
  if (state.currentConvId) qs.push(`conv_id=${state.currentConvId}`);
  else if (state.accountId !== null) qs.push(`account_id=${state.accountId}`);
  const q = qs.length ? `?${qs.join('&')}` : '';

  let d;
  try {
    d = await api('/api/stats' + q);
  } catch (err) {
    body.innerHTML = `<div class="hint">读取失败：${esc(err.message)}</div>`;
    return;
  }
  if (!d.total) {
    body.innerHTML = '<div class="hint">暂无数据</div>';
    return;
  }

  const typeName = {
    text: '文本', image: '图片', voice: '语音', video: '视频',
    file: '文件', emoji: '表情', link: '链接', quote: '引用',
    miniprogram: '小程序', channels: '视频号', chat_history: '聊天记录',
    location: '位置', card: '名片', transfer: '转账', redpacket: '红包',
    system: '系统', other: '其他',
  };
  const maxType = Math.max(...d.by_type.map(x => x.n), 1);
  const maxHour = Math.max(...d.by_hour.map(x => x.n), 1);
  const maxSender = Math.max(...d.by_sender.map(x => x.n), 1);

  const bars = (arr, labelFn, max) => arr.map(x => `
    <div class="bar-row">
      <div class="bar-label" title="${esc(labelFn(x))}">${esc(labelFn(x))}</div>
      <div class="bar-track"><div class="bar-fill" style="width:${(x.n / max * 100).toFixed(1)}%"></div></div>
      <div class="bar-val">${x.n}</div>
    </div>`).join('');

  body.innerHTML = `
    <div class="stat-grid">
      <div class="stat-card"><div class="v">${d.total}</div><div class="l">总消息数</div></div>
      <div class="stat-card"><div class="v">${d.self}</div><div class="l">我发出</div></div>
      <div class="stat-card"><div class="v">${d.other}</div><div class="l">对方发出</div></div>
      <div class="stat-card"><div class="v">${d.by_sender.length}</div><div class="l">参与人</div></div>
    </div>
    <div class="stat-sec">
      <h4>时间跨度</h4>
      <div style="font-size:13px;color:var(--text-2)">${esc(d.start)} → ${esc(d.end)}</div>
    </div>
    <div class="stat-sec">
      <h4>消息类型分布</h4>
      ${bars(d.by_type, x => typeName[x.type] || x.type, maxType)}
    </div>
    <div class="stat-sec">
      <h4>活跃时段（24 小时）</h4>
      ${bars(d.by_hour, x => `${String(x.h).padStart(2, '0')}:00`, maxHour)}
    </div>
    <div class="stat-sec">
      <h4>发言排行</h4>
      ${bars(d.by_sender, x => x.sender || '未知', maxSender)}
    </div>`;
}
