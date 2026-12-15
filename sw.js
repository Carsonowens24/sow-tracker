// Keeps a copy of the app on the phone so it opens with no signal.
// With a connection it loads the newest version; if the connection is
// missing or slow (over 3 seconds) it opens the copy saved on the phone.
const CACHE = 'sow-tracker-v4';
const DATA = 'sow-tracker-data';   // the reminder list the app saves for notifications
const FILES = ['./', 'index.html', 'manifest.webmanifest', 'app-icon-180.png', 'app-icon-512.png', 'logo.jpg'];
const WAIT_MS = 3000;

self.addEventListener('install', (e) => {
  e.waitUntil(
    caches.open(CACHE)
      .then((c) => c.addAll(FILES.map((f) => new Request(f, { cache: 'reload' }))))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE && k !== DATA).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET' || new URL(req.url).origin !== location.origin) return;
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const saved = await cache.match(req, { ignoreSearch: true });
    const fresh = fetch(req.url, { cache: 'no-cache' }).then((res) => {
      if (res && res.ok) cache.put(req, res.clone());
      return res;
    });
    if (!saved) return fresh;
    const slow = new Promise((resolve) => setTimeout(() => resolve(null), WAIT_MS));
    const res = await Promise.race([fresh.catch(() => null), slow]);
    return res && res.ok ? res : saved;
  })());
});

// A "wake up" arrives from the notification service with no details in it.
// The phone asks the service what it was for (the daily reminder, a test, or new jobs
// someone added), then fills in the sow details from the reminder list saved on this phone.
self.addEventListener('push', (e) => {
  e.waitUntil((async () => {
    let list = [];
    let cfg = {};
    try {
      const cache = await caches.open(DATA);
      const saved = await cache.match(new URL('reminders.json', self.registration.scope).href);
      if (saved) list = await saved.json();
      const conf = await cache.match(new URL('config.json', self.registration.scope).href);
      if (conf) cfg = await conf.json();
    } catch (err) {}
    let msgs = null;   // null = could not ask the service
    try {
      const sub = await self.registration.pushManager.getSubscription();
      if (cfg.url && sub) {
        const res = await fetch(cfg.url + '/inbox', {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ endpoint: sub.endpoint })
        });
        const out = await res.json();
        if (out && Array.isArray(out.messages)) msgs = out.messages;
      }
    } catch (err) {}

    const d = new Date();
    const pad = (n) => (n < 10 ? '0' : '') + n;
    const today = d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
    const icon = 'app-icon-180.png';
    const shown = [];

    const MO = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    const nice = (iso) => { const p = String(iso).split('-'); return p.length === 3 ? MO[+p[1] - 1] + ' ' + (+p[2]) : iso; };
    const jobs = (msgs || []).filter((m) => m.kind === 'job');
    if (jobs.length) {
      const one = jobs[0];
      const title = jobs.length === 1 ? 'New job: ' + one.text : jobs.length + ' new jobs';
      const body = jobs.length === 1
        ? [one.by ? 'Added by ' + one.by : '', one.due ? 'Due ' + nice(one.due) : ''].filter(Boolean).join(' \u00B7 ') || 'Open Sow Tracker to see it.'
        : jobs.map((j) => j.text).join('\n');
      shown.push(self.registration.showNotification(title, { body, tag: 'job-' + Date.now(), icon }));
    }

    // Farm chat: "Mark: On it." or, for several at once, "3 new messages"
    const chats = (msgs || []).filter((m) => m.kind === 'chat');
    if (chats.length) {
      const title = chats.length === 1 ? (chats[0].by || 'Farm chat') : chats.length + ' new chat messages';
      const body = chats.length === 1 ? chats[0].text : chats.slice(-4).map((m) => (m.by ? m.by + ': ' : '') + m.text).join('\n');
      shown.push(self.registration.showNotification(title, { body, tag: 'farm-chat', renotify: true, icon, data: { open: 'chat' } }));
    }

    const isTest = (msgs || []).some((m) => m.kind === 'test');
    const isDaily = (msgs || []).some((m) => m.kind === 'daily');
    if (isTest || isDaily || !shown.length) {
      const due = list.filter((x) => x.date === today);
      let title = 'Sow Tracker';
      let body = isTest || msgs === null && !due.length ? 'Notifications are working. Nothing is due today.' : 'Open Sow Tracker to see what is new.';
      let data = {};
      if (due.length === 1) { title = due[0].title; body = due[0].body; if (due[0].open) data = { open: due[0].open }; }
      else if (due.length > 1) { title = due.length + ' due today'; body = due.map((x) => x.title).join('\n'); }
      shown.push(self.registration.showNotification(title, { body, tag: 'sow-due-' + today, icon, data }));
    }
    await Promise.all(shown);
  })());
});

// Tapping a notification opens the app; a herd report notification opens the report.
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const open = e.notification.data && e.notification.data.open;
  e.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    if (wins.length) {
      if (open) wins[0].postMessage({ open });
      return wins[0].focus();
    }
    return self.clients.openWindow(self.registration.scope + (open ? '#' + open : ''));
  })());
});
