import { api } from './api.js';
import { state } from './state.js';
import { $, $$, esc } from './utils.js';
import { jumpToWindow } from './chat.js';

const WEEK_CN = ['日', '一', '二', '三', '四', '五', '六'];

function localDate(d) {
  const p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

export async function openDatePicker() {
  if (!state.currentConvId) { alert('请先打开一个会话'); return; }
  $('#datePanel').style.display = 'flex';
  const body = $('#dateBody');
  const ck = `${state.currentConvId}|${state.accountId ?? ''}`;
  let d = state.calCache.get(ck);
  if (!d) {
    body.innerHTML = '<div class="hint">读取中…</div>';
    try {
      d = await api(`/api/calendar?conv_id=${state.currentConvId}&limit=4000`);
      state.calCache.set(ck, d);
    } catch (err) {
      body.innerHTML = `<div class="hint">读取失败：${esc(err.message)}</div>`;
      return;
    }
  }
  if (!d.days || !d.days.length) {
    body.innerHTML = '<div class="hint">该会话暂无可用时间数据</div>';
    return;
  }
  state.calDays = {};
  d.days.forEach(x => { state.calDays[x.d] = x; });
  state.calFirst = d.first || d.days[d.days.length - 1].d;
  state.calLast = d.last || d.days[0].d;
  state.calYM = String(state.calLast).slice(0, 7);
  renderDateBody();
}

export function renderDateBody() {
  $$('#calView .scope-btn').forEach(b =>
    b.classList.toggle('active', b.dataset.view === state.calView));
  if (state.calView === 'list') renderDayList();
  else renderMonthCalendar();
}

function renderMonthCalendar() {
  const body = $('#dateBody');
  const [ys, ms] = state.calYM.split('-');
  const y = Number(ys), m = Number(ms);
  const pad2 = n => String(n).padStart(2, '0');
  const daysInMonth = new Date(y, m, 0).getDate();
  const lead = new Date(y, m - 1, 1).getDay();
  const todayKey = localDate(new Date());
  const nums = Object.values(state.calDays).map(x => x.n);
  const maxN = Math.max(1, ...nums);

  let cells = '';
  for (let i = 0; i < lead; i++) cells += '<div class="cal-cell empty"></div>';
  let monthTotal = 0;
  for (let d = 1; d <= daysInMonth; d++) {
    const key = `${ys}-${pad2(m)}-${pad2(d)}`;
    const rec = state.calDays[key];
    const cls = ['cal-cell'];
    if (rec) { cls.push('has'); monthTotal += rec.n; }
    if (key === todayKey) cls.push('today');
    const lvl = rec ? Math.min(3, Math.max(1, Math.ceil(rec.n / maxN * 3))) : 0;
    cells += `<div class="${cls.join(' ')}"${rec ? ` data-day="${key}" title="${rec.n} 条"` : ''} data-lvl="${lvl}">`
      + `<span class="cc-d">${d}</span>`
      + (rec ? `<span class="cc-n">${rec.n}</span>` : '')
      + `</div>`;
  }
  const tail = (7 - (lead + daysInMonth) % 7) % 7;
  for (let i = 0; i < tail; i++) cells += '<div class="cal-cell empty"></div>';

  body.innerHTML =
    `<div class="cal-head">
       <button class="ic-btn sm" id="calPrev" title="上一月">‹</button>
       <b class="cal-ym">${y} 年 ${m} 月</b>
       <button class="ic-btn sm" id="calNext" title="下一月">›</button>
       <span class="cal-month-sum">本月 ${monthTotal} 条</span>
     </div>
     <div class="cal-week">${WEEK_CN.map(w => `<span>${w}</span>`).join('')}</div>
     <div class="cal-grid">${cells}</div>
     <div class="cal-foot">记录范围 ${state.calFirst} ~ ${state.calLast} · 点击有消息的日期精准定位</div>`;

  $('#calPrev').addEventListener('click', () => shiftMonth(-1));
  $('#calNext').addEventListener('click', () => shiftMonth(1));
  $$('.cal-cell.has', body).forEach(el => {
    el.addEventListener('click', () => jumpToDay(el.dataset.day));
  });
}

function shiftMonth(delta) {
  let [y, m] = state.calYM.split('-').map(Number);
  m += delta;
  if (m < 1) { m = 12; y--; }
  if (m > 12) { m = 1; y++; }
  state.calYM = `${y}-${String(m).padStart(2, '0')}`;
  renderMonthCalendar();
}

function renderDayList() {
  const body = $('#dateBody');
  const days = Object.values(state.calDays).sort((a, b) => a.d < b.d ? -1 : 1);
  const max = Math.max(1, ...days.map(x => x.n));
  body.innerHTML =
    `<div class="cal-sum">${days.length} 天有记录 · ${state.calFirst} ~ ${state.calLast}</div>`
    + '<div class="cal-list">' + days.map(x => {
      const pct = Math.max(4, Math.round(x.n / max * 100));
      const badge = [
        x.img ? `${x.img} 图` : '', x.vid ? `${x.vid} 视频` : '',
        x.fil ? `${x.fil} 文件` : '', x.voi ? `${x.voi} 语音` : '',
      ].filter(Boolean).join(' · ');
      return `<div class="cal-item" data-day="${x.d}">
        <div class="cal-day">${x.d}</div>
        <div class="cal-meta"><span class="cal-n">${x.n} 条</span>${badge ? `<span class="cal-badge">${badge}</span>` : ''}</div>
        <div class="cal-bar"><i style="width:${pct}%"></i></div>
      </div>`;
    }).join('') + '</div>';
  $$('.cal-item', body).forEach(el => {
    el.addEventListener('click', () => jumpToDay(el.dataset.day));
  });
}

async function jumpToDay(day) {
  if (!state.currentConvId) return;
  const loc = await api(`/api/locate?conv_id=${state.currentConvId}&date=${encodeURIComponent(day)}`);
  if (!loc.found) { alert('该日期没有消息'); return; }
  $('#datePanel').style.display = 'none';
  if (state.chatTypeFilter) {
    state.chatTypeFilter = '';
    $$('#chatTypeBar .type-chip').forEach(b =>
      b.classList.toggle('active', (b.dataset.type || '') === '')
    );
  }
  await jumpToWindow(loc, loc.msg_id);
}
