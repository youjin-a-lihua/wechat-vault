import { api, postJson } from './api.js';
import { state } from './state.js';
import { $, $$ } from './utils.js';
import { initSSE } from './sse.js';
import { bindLightbox } from './lightbox.js';
import {
  closeAcctMenu, initSidebar, loadAccounts, loadConvs, openAcctMenu,
} from './sidebar.js';
import {
  appendIncomingLatest, focusMatch, initChatTypeBar, loadLatestWindow, loadNewer,
  loadOlder, onChatScroll, openConv, resetChat, scrollToBottom, scrollToTop, updateFindBar,
} from './chat.js';
import { openSearch, runFinder, syncFinderUI } from './search.js';
import { openDatePicker, renderDateBody } from './calendar.js';
import { openStats } from './stats.js';
import { openExport } from './export.js';
import { openAdminDrawer, refreshKeyBanner, updateJobProgressUI } from './admin.js';
import { initGalleryUI, loadGallery, setGalleryMode } from './gallery.js';

const VALID_PALETTES = ['pine', 'sea', 'iris', 'carmine', 'wheat', 'graphite'];

function applyTheme(t) {
  const mode = t === 'dark' ? 'dark' : 'light';
  document.documentElement.dataset.theme = mode;
  localStorage.setItem('wv_theme', mode);
  const meta = $('#metaThemeColor');
  if (meta) meta.setAttribute('content', mode === 'dark' ? '#110f0d' : '#f5f0e4');
  const b = $('#btnTheme');
  if (b) {
    b.innerHTML = `<svg class="ico ico-hd"><use href="#${mode === 'dark' ? 'i-sun' : 'i-moon'}"></use></svg>`;
  }
}

function applyPalette(p) {
  const pal = VALID_PALETTES.includes(p) ? p : 'pine';
  document.documentElement.dataset.wkPalette = pal;
  localStorage.setItem('wv_palette', pal);
  $$('#paletteGrid .wk-palette-card').forEach(btn =>
    btn.classList.toggle('active', btn.dataset.palette === pal)
  );
}

applyTheme(localStorage.getItem('wv_theme') || 'light');
applyPalette(localStorage.getItem('wv_palette') || 'sea');

const btnTheme = $('#btnTheme');
if (btnTheme) {
  btnTheme.addEventListener('click', () => {
    applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
  });
}

// Monet palette popover
const palBtn = $('#btnPalette');
const palPop = $('#palettePopover');
if (palBtn && palPop) {
  palBtn.addEventListener('click', e => {
    e.stopPropagation();
    closeAcctMenu();
    palPop.classList.toggle('open');
  });
  palPop.addEventListener('click', e => e.stopPropagation());
  $$('#paletteGrid .wk-palette-card').forEach(card => {
    card.addEventListener('click', () => {
      applyPalette(card.dataset.palette);
      palPop.classList.remove('open');
    });
  });
}

let searchTimer = null;
$('#convSearch').addEventListener('input', e => {
  state.filter = e.target.value.trim();
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => loadConvs(), 180);
});

$$('.tab[data-sort]').forEach(t => {
  t.addEventListener('click', () => {
    $$('.tab[data-sort]').forEach(x => x.classList.remove('active'));
    t.classList.add('active');
    state.sort = t.dataset.sort;
    loadConvs();
  });
});

$('#acctSwitcher').addEventListener('click', e => {
  e.stopPropagation();
  if (palPop) palPop.classList.remove('open');
  openAcctMenu();
});
document.addEventListener('click', () => {
  closeAcctMenu();
  if (palPop) palPop.classList.remove('open');
});

if ($('#btnBack')) {
  $('#btnBack').addEventListener('click', () => $('#app').classList.remove('in-chat'));
}
if ($('#btnJumpTop')) $('#btnJumpTop').addEventListener('click', scrollToTop);
if ($('#btnJumpBottom')) {
  $('#btnJumpBottom').addEventListener('click', async () => {
    if (state.hasNewer) await loadLatestWindow();
    else scrollToBottom(true);
  });
}
$('#btnLoadOlder').addEventListener('click', () => loadOlder(false));
$('#btnLoadNewer').addEventListener('click', loadNewer);
$('#msgScroller').addEventListener('scroll', onChatScroll, { passive: true });
$('#jumpToday').addEventListener('click', async () => {
  if (state.hasNewer) await loadLatestWindow();
  else scrollToBottom(true);
});

// Top nav & Gallery toggle
if ($('#navChat')) {
  $('#navChat').addEventListener('click', () => setGalleryMode(false));
}
if ($('#btnGallery')) {
  $('#btnGallery').addEventListener('click', () => {
    setGalleryMode(state.activeNav !== 'gallery');
  });
}

// Mobile bottom bar delegates to desktop buttons
$$('#mobileNav .mnav-item').forEach(btn => {
  btn.addEventListener('click', () => {
    const target = $(`#${btn.dataset.target}`);
    if (target) target.click();
  });
});

// Chat in-page find
$('#btnFind').addEventListener('click', () => {
  const b = $('#findBar');
  b.style.display = b.style.display === 'flex' ? 'none' : 'flex';
  if (b.style.display === 'flex') $('#findInput').focus();
});
$('#findClose').addEventListener('click', () => {
  $('#findBar').style.display = 'none';
  updateFindBar('');
});
$('#findInput').addEventListener('input', e => updateFindBar(e.target.value));
$('#findPrev').addEventListener('click', () => focusMatch(state.findIdx - 1));
$('#findNext').addEventListener('click', () => focusMatch(state.findIdx + 1));

// Global search modal
let gsTimer = null;
$('#btnGlobalSearch').addEventListener('click', openSearch);
$('#gSearchClose').addEventListener('click', () => { $('#searchPanel').style.display = 'none'; });
$('#globalSearchInput').addEventListener('input', () => {
  clearTimeout(gsTimer);
  gsTimer = setTimeout(() => runFinder(false), 220);
});
$$('#findScope .scope-btn').forEach(b => {
  b.addEventListener('click', () => {
    if (b.disabled) return;
    state.findScope = b.dataset.scope;
    syncFinderUI();
    runFinder(false);
  });
});
$$('#findTypes .chip').forEach(b => {
  b.addEventListener('click', () => {
    state.findTypes = b.dataset.type || '';
    syncFinderUI();
    runFinder(false);
  });
});
const localDateStr = d => {
  const p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
};
$$('#findQuick .q-btn[data-q]').forEach(b => {
  b.addEventListener('click', () => {
    const q = b.dataset.q;
    const now = new Date();
    const to = localDateStr(now);
    if (q === 'all') { state.findFrom = ''; state.findTo = ''; }
    else if (q === '7d') { state.findFrom = localDateStr(new Date(Date.now() - 6 * 86400000)); state.findTo = to; }
    else if (q === '30d') { state.findFrom = localDateStr(new Date(Date.now() - 29 * 86400000)); state.findTo = to; }
    else if (q === 'year') { state.findFrom = `${now.getFullYear()}-01-01`; state.findTo = to; }
    syncFinderUI();
    runFinder(false);
  });
});
$('#findFrom').addEventListener('change', e => { state.findFrom = e.target.value; runFinder(false); });
$('#findTo').addEventListener('change', e => { state.findTo = e.target.value; runFinder(false); });
$('#findOpenCal').addEventListener('click', () => {
  if (!state.currentConvId) { alert('请先打开一个会话'); return; }
  $('#searchPanel').style.display = 'none';
  openDatePicker();
});

// Calendar picker
$('#btnFindDate').addEventListener('click', openDatePicker);
$('#dateClose').addEventListener('click', () => { $('#datePanel').style.display = 'none'; });
$$('#calView .scope-btn').forEach(b => {
  b.addEventListener('click', () => {
    state.calView = b.dataset.view;
    renderDateBody();
  });
});

// Stats / Admin / Export / Logout
$('#btnStats').addEventListener('click', openStats);
$('#statsClose').addEventListener('click', () => { $('#statsPanel').style.display = 'none'; });
$('#btnArchive').addEventListener('click', openAdminDrawer);
$('#archiveClose').addEventListener('click', () => { $('#archivePanel').style.display = 'none'; });
if ($('#btnBannerKeys')) $('#btnBannerKeys').addEventListener('click', openAdminDrawer);
if ($('#emptyOpenSearch')) $('#emptyOpenSearch').addEventListener('click', openSearch);
if ($('#emptyOpenGallery')) $('#emptyOpenGallery').addEventListener('click', () => setGalleryMode(true));
if ($('#emptyOpenArchive')) $('#emptyOpenArchive').addEventListener('click', openAdminDrawer);
$('#btnExport').addEventListener('click', () => {
  if (state.currentConvId) openExport(state.currentConvId);
});
$('#btnExportAll').addEventListener('click', () => openExport(null));
$('#exportClose').addEventListener('click', () => { $('#exportPanel').style.display = 'none'; });

if ($('#btnLogout')) {
  $('#btnLogout').addEventListener('click', () => { $('#logoutPanel').style.display = 'flex'; });
}
$('#logoutClose').addEventListener('click', () => { $('#logoutPanel').style.display = 'none'; });
async function clearClientCaches() {
  try {
    if ('caches' in window) {
      const keys = await caches.keys();
      await Promise.all(keys.map(k => caches.delete(k)));
    }
  } catch {}
}
$('#btnLogoutOne').addEventListener('click', async () => {
  await postJson('/api/logout', { all: false });
  await clearClientCaches();
  location.href = '/login';
});
$('#btnLogoutAll').addEventListener('click', async () => {
  await postJson('/api/logout', { all: true });
  await clearClientCaches();
  location.href = '/login';
});

['#searchPanel', '#datePanel', '#statsPanel', '#archivePanel', '#exportPanel', '#logoutPanel'].forEach(sel => {
  const el = $(sel);
  if (!el) return;
  el.addEventListener('click', e => { if (e.target === el) el.style.display = 'none'; });
});

async function refreshWechatCard() {
  try {
    const s = await api('/api/wechat/status');
    const ready = Boolean(s.installed || s.phase === 'done');
    const url = s.desktop_url || '/wechat-desktop';
    state.desktopUrl = url;
    const railWx = $('#btnWechatRail');
    if (railWx) {
      railWx.href = url;
      railWx.style.display = ready ? 'inline-flex' : 'none';
    }
  } catch {}
}

document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    openSearch();
  } else if (e.key === 'Escape') {
    if (palPop) palPop.classList.remove('open');
    closeAcctMenu();
    if ($('#searchPanel').style.display === 'flex') $('#searchPanel').style.display = 'none';
    if ($('#datePanel').style.display === 'flex') $('#datePanel').style.display = 'none';
    if ($('#statsPanel').style.display === 'flex') $('#statsPanel').style.display = 'none';
    if ($('#archivePanel').style.display === 'flex') $('#archivePanel').style.display = 'none';
    if ($('#exportPanel').style.display === 'flex') $('#exportPanel').style.display = 'none';
    if ($('#logoutPanel').style.display === 'flex') $('#logoutPanel').style.display = 'none';
  }
});

(async function boot() {
  bindLightbox();
  initChatTypeBar();
  initGalleryUI();
  initSidebar({
    onSelectConv: id => {
      setGalleryMode(false);
      openConv(id, syncFinderUI);
    },
    onAccountChange: async () => {
      resetChat();
      await loadConvs();
      if (state.activeNav === 'gallery') await loadGallery(true);
    },
    onGroupFilterChange: async () => {
      await loadConvs();
    },
  });
  await Promise.all([loadAccounts(), loadConvs(), refreshWechatCard()]);
  await refreshKeyBanner();

  initSSE({
    onDataUpdated: async () => {
      state.calCache.clear();
      await Promise.all([loadAccounts(), loadConvs(), refreshKeyBanner()]);
      await appendIncomingLatest();
      if (state.activeNav === 'gallery') await loadGallery(true);
    },
    onJobUpdate: async job => {
      updateJobProgressUI(job);
      if (job.status === 'done' || job.status === 'failed') {
        await refreshKeyBanner();
      }
    },
  });
})();

if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('/sw.js').catch(() => {});
}
