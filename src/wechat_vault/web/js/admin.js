import { api, postJson } from './api.js';
import { state } from './state.js';
import { $, esc, fmtBytes, fmtTime, safeUrl } from './utils.js';

export async function refreshKeyBanner() {
  const banner = $('#keyBanner');
  if (!banner) return;
  try {
    const k = await api('/api/keys/status');
    const configured = Boolean(k.has_passphrase || k.has_all_keys || (k.all_keys_count || 0) > 0);
    const hasData = (state.accounts || []).some(a => (a.msg_count || 0) > 0);
    banner.style.display = (!configured && !hasData) ? 'flex' : 'none';
  } catch {
    banner.style.display = 'none';
  }
}

export function updateJobProgressUI(job) {
  const box = $('#adminJobBox');
  if (!box || !job) return;
  const raw = Number(job.progress || 0);
  const pct = Math.max(0, Math.min(100, Math.round(raw > 0 && raw <= 1 ? raw * 100 : raw)));
  const statusMap = {
    running: '执行中',
    done: '已完成',
    partial: '部分完成',
    skipped: '已跳过',
    failed: '失败',
  };
  const statusLabel = statusMap[job.status] || job.status;
  box.innerHTML = `
    <div class="job-progress">
      <div class="jp-head">
        <b>${esc(job.kind || '任务')} · ${esc(statusLabel)}</b>
        <span>${pct}%</span>
      </div>
      <div class="jp-bar"><i style="width:${pct}%"></i></div>
      <div class="jp-msg">${esc(job.message || job.error || '')}</div>
    </div>`;
}

export async function openAdminDrawer() {
  $('#archivePanel').style.display = 'flex';
  const body = $('#archiveBody');
  body.innerHTML = '<div class="hint">正在读取系统状态…</div>';

  const [health, keyStat, wxStat, jobsRes, rawRes] = await Promise.all([
    api('/api/health/summary').catch(() => ({})),
    api('/api/keys/status').catch(() => ({})),
    api('/api/wechat/status').catch(() => ({})),
    api('/api/jobs').catch(() => ({ items: [] })),
    api('/api/raw-archives').catch(() => ({ generations: [], total_bytes: 0 })),
  ]);

  const cov = health.media_coverage || {};
  const mediaCards = ['image', 'video', 'voice', 'file', 'emoji'].map(t => {
    const c = cov[t] || { total: 0, linked: 0, full_linked: 0 };
    const names = { image: '图片', video: '视频', voice: '语音', file: '文件', emoji: '表情包' };
    const pct = c.total ? Math.round((c.linked / c.total) * 100) : 0;
    const extra = t === 'image' && c.full_linked ? ` · 原图 ${c.full_linked}` : '';
    return `
      <div class="adm-cov-item">
        <div class="adm-cov-k">${names[t]}</div>
        <div class="adm-cov-v">${(c.linked || 0).toLocaleString()} / ${(c.total || 0).toLocaleString()}</div>
        <div class="adm-cov-s">匹配率 ${pct}%${extra}</div>
      </div>`;
  }).join('');

  const kd = keyStat.key_daemon || {};
  const kdCount = Number(kd.matched_dbs ?? 0);
  const kdTotal = Number(kd.total_dbs ?? 0);
  const kdText = kd.message
    ? `${kd.message}${kdCount > 0 ? `（已获取 ${kdCount}${kdTotal ? `/${kdTotal}` : ''} 个分库密钥）` : ''}`
    : (keyStat.all_keys_count ? `已就绪（共 ${keyStat.all_keys_count} 个分库密钥）` : '尚未配置密钥');

  const rawInfo = health.raw_archive || {};
  const rawGens = rawRes.generations || [];
  const rawFilesCount = Number(rawInfo.files || rawGens.reduce((s, g) => s + (g.n_files || 0), 0));
  const rawTotalBytes = Number(rawInfo.bytes || rawGens.reduce((s, g) => s + (g.bytes || 0), 0));
  const rawListHtml = rawGens.slice(0, 6).map(g =>
    `<div class="adm-raw-row"><span>${esc(g.day || '')} · ${g.n_files || 0} 个分库</span><span>${fmtBytes(g.bytes || 0)}</span></div>`
  ).join('');

  const jobStatusText = s => ({
    done: '完成',
    partial: '部分完成',
    skipped: '已跳过',
    running: '运行中',
    failed: '失败',
  }[s] || s);

  const recentJobs = (jobsRes.items || []).slice(0, 6).map(j => {
    let detail = j.message || '';
    if (j.kind === 'import' && j.result && j.result.inbox) {
      const ib = j.result.inbox;
      detail = `发现 ${ib.scanned || 0} 文件 · 新增 ${ib.added || 0} 条 · 跳过 ${ib.skipped_files || 0}${ib.failed_files ? ` · 失败 ${ib.failed_files}` : ''}`;
    } else if (j.kind === 'backup' && j.result && j.result.skipped) {
      detail = '未启用冷备（请配置 WV_COLD_DIR）';
    }
    return `<div class="adm-job-row">
      <span>${esc(j.kind)} · ${esc(jobStatusText(j.status))}</span>
      <span>${esc(detail)}</span>
      <span class="adm-job-t">${j.started_at ? esc(fmtTime(j.started_at, false)) : ''}</span>
    </div>`;
  }).join('');

  const runningJob = (jobsRes.items || []).find(j => j.status === 'running') || state.activeJob;
  const wxReady = Boolean(wxStat.installed || wxStat.phase === 'done');
  const wxCanInstallLocal = Boolean(wxStat.can_install_local);

  body.innerHTML = `
    <div class="adm-sec">
      <h4>数据与媒体概览</h4>
      <div class="adm-summary">
        <div>主库体积：<b>${fmtBytes(health.db_bytes || 0)}</b></div>
        <div>原始备份：<b>${rawFilesCount}</b> 个分库文件（${fmtBytes(rawTotalBytes)}）</div>
      </div>
      <div class="adm-cov-grid">${mediaCards}</div>
    </div>

    <div class="adm-sec">
      <h4>微信连接与自动同步</h4>
      <div class="adm-row">
        <div>
          <div><b>微信桌面容器</b>：${wxReady ? '<span class="ok-txt">已就绪</span>' : `<span>${esc(wxStat.message || '未就绪')}</span>`}</div>
          <div class="adm-sub">扫码登录电脑版微信后，后台自动获取密钥并增量同步聊天记录</div>
        </div>
        <div class="adm-btns">
          ${wxReady
            ? `<a class="btn-mini primary" href="${esc(safeUrl(state.desktopUrl) || '/wechat-desktop')}" target="_blank" rel="noopener">打开微信桌面</a>`
            : (wxCanInstallLocal
                ? `<button class="btn-mini primary" id="btnAdminWxStart">安装/启动微信</button>`
                : `<span class="adm-sub" style="margin:0">需启用 Compose <code>--profile wechat</code></span>`)}
          <button class="btn-mini primary" id="btnSyncNow">立即同步聊天记录</button>
          <button class="btn-mini" id="btnImportNow">仅导入导出文件</button>
          <button class="btn-mini" id="btnBackupNow">备份加密库</button>
        </div>
      </div>
      <div id="adminJobBox"></div>
    </div>

    <div class="adm-sec">
      <h4>密钥管理（自动检测 / 手工导入）</h4>
      <div class="adm-sub" style="margin-bottom:8px">当前状态：${esc(kdText)}${keyStat.passphrase_masked ? ` · Passphrase: <code>${esc(keyStat.passphrase_masked)}</code>` : ''}</div>
      <div class="adm-key-box">
        <textarea id="keyPasteInput" rows="2" placeholder="粘贴 64 位十六进制密钥（passphrase）或 all_keys.json 内容…"></textarea>
        <div class="adm-key-actions">
          <button class="btn-mini primary" id="btnUploadKey">验证并保存密钥</button>
          <label class="btn-mini file-btn">上传 JSON 文件<input type="file" id="keyFileInput" accept=".json,.txt" hidden></label>
        </div>
        <div id="keyUploadMsg" class="adm-msg"></div>
      </div>
    </div>

    ${rawListHtml ? `<div class="adm-sec"><h4>已留存的原始库快照</h4>${rawListHtml}</div>` : ''}
    ${recentJobs ? `<div class="adm-sec"><h4>最近任务记录</h4>${recentJobs}</div>` : ''}
  `;

  if (runningJob) updateJobProgressUI(runningJob);

  const btnStartWx = $('#btnAdminWxStart', body);
  if (btnStartWx) {
    btnStartWx.addEventListener('click', async () => {
      btnStartWx.disabled = true;
      btnStartWx.textContent = '启动中…';
      try {
        await postJson('/api/wechat/install', {});
        await openAdminDrawer();
      } catch (e) {
        alert(`启动失败：${e.message}`);
        btnStartWx.disabled = false;
        btnStartWx.textContent = '启动微信容器';
      }
    });
  }

  $('#btnSyncNow', body).addEventListener('click', async () => {
    try {
      const res = await postJson('/api/jobs/sync', {});
      const job = res.job || { id: res.job_id, kind: 'sync', status: 'running', progress: 2, message: '已加入同步队列…' };
      state.activeJob = job;
      updateJobProgressUI(job);
    } catch (e) {
      updateJobProgressUI({ kind: 'sync', status: 'failed', progress: 0, message: e.message });
    }
  });

  $('#btnImportNow', body).addEventListener('click', async () => {
    try {
      const res = await postJson('/api/jobs/import', {});
      const job = res.job || { id: res.job_id, kind: 'import', status: 'running', progress: 5, message: '正在扫描 inbox 导出文件…' };
      state.activeJob = job;
      updateJobProgressUI(job);
    } catch (e) {
      updateJobProgressUI({ kind: 'import', status: 'failed', progress: 0, message: e.message });
    }
  });

  $('#btnBackupNow', body).addEventListener('click', async () => {
    try {
      const res = await postJson('/api/jobs/backup', {});
      const job = res.job || { id: res.job_id, kind: 'backup', status: 'running', progress: 5, message: '开始冷备微信原始文件…' };
      state.activeJob = job;
      updateJobProgressUI(job);
    } catch (e) {
      updateJobProgressUI({ kind: 'backup', status: 'failed', progress: 0, message: e.message });
    }
  });

  const submitKeyPayload = async text => {
    const msg = $('#keyUploadMsg', body);
    const val = (text || '').trim();
    if (!val) {
      msg.textContent = '请先输入或选择密钥文件';
      msg.className = 'adm-msg err';
      return;
    }
    msg.textContent = '正在校验密钥…';
    msg.className = 'adm-msg';
    try {
      let bodyPayload;
      if (val.startsWith('{')) {
        try {
          const parsed = JSON.parse(val);
          bodyPayload = (parsed && typeof parsed === 'object' && !Array.isArray(parsed))
            ? parsed
            : { input: val };
        } catch {
          bodyPayload = { input: val };
        }
      } else {
        bodyPayload = { input: val };
      }
      const res = await postJson('/api/keys/upload', bodyPayload);
      const count = res.derived_count || res.keys_count || 0;
      const judge = Array.isArray(res.judge) ? res.judge : [];
      if (res.verified === true) {
        const okSum = judge.reduce((s, j) => s + Number(j.ok || 0), 0);
        const failSum = judge.reduce((s, j) => s + Number(j.failed || 0), 0);
        if (failSum > 0) {
          msg.textContent = `部分分库校验通过（成功 ${okSum} / 失败 ${failSum}），密钥已保存`;
          msg.className = 'adm-msg';
        } else {
          msg.textContent = `校验通过，密钥已保存（可用分库 ${okSum || count} 个）`;
          msg.className = 'adm-msg ok';
        }
      } else {
        msg.textContent = `密钥已保存，待微信数据库到位后自动验证${count ? `（识别到 ${count} 项）` : ''}`;
        msg.className = 'adm-msg';
      }
      await refreshKeyBanner();
    } catch (e) {
      msg.textContent = `校验失败：${e.message}`;
      msg.className = 'adm-msg err';
    }
  };

  $('#btnUploadKey', body).addEventListener('click', () => {
    submitKeyPayload($('#keyPasteInput', body).value);
  });

  const fileInput = $('#keyFileInput', body);
  if (fileInput) {
    fileInput.addEventListener('change', async () => {
      const f = fileInput.files && fileInput.files[0];
      if (!f) return;
      const txt = await f.text();
      $('#keyPasteInput', body).value = txt;
      await submitKeyPayload(txt);
    });
  }
}
