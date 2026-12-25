const VER = 'wv-v2.6.0';
const ASSETS = [
  '/manifest.webmanifest',
  '/css/tokens.css',
  '/css/app.css',
  '/css/atelier.css',
  '/js/state.js',
  '/js/api.js',
  '/js/utils.js',
  '/js/sse.js',
  '/js/lightbox.js',
  '/js/sidebar.js',
  '/js/chat.js',
  '/js/search.js',
  '/js/calendar.js',
  '/js/stats.js',
  '/js/export.js',
  '/js/admin.js',
  '/js/gallery.js',
  '/js/main.js',
];

self.addEventListener('install', e => {
  e.waitUntil(
    caches.open(VER).then(c => c.addAll(ASSETS)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => k !== VER).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const u = new URL(req.url);
  if (u.origin !== location.origin) return;
  if (req.mode === 'navigate' || u.pathname === '/' || u.pathname === '/login') return;
  if (u.pathname.startsWith('/api/') || u.pathname.startsWith('/media/')) return;
  if (u.pathname.startsWith('/wechat-desktop')) return;

  e.respondWith(
    fetch(req)
      .then(res => {
        if (res.ok && !res.redirected && res.type === 'basic') {
          const cp = res.clone();
          caches.open(VER).then(c => c.put(req, cp)).catch(() => {});
        }
        return res;
      })
      .catch(() => caches.match(req))
  );
});
