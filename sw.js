// Keeps a copy of the app on the phone so it opens with no signal.
// With a connection it loads the newest version; if the connection is
// missing or slow (over 3 seconds) it opens the copy saved on the phone.
const CACHE = 'sow-tracker-v5';
const DATA = 'sow-tracker-data';   // the reminder list the app saves for notifications
const FILES = ['./', 'index.html', 'manifest.webmanifest', 'farrowly-icon-180.png', 'farrowly-icon-512.png', 'farrowly-open.svg', 'logo.jpg'];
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
// The phone asks the service what it was for (the daily reminder, a test, new jobs or chat),
// then fills in the details: from the farm's latest reminder list on the service when the phone
// is on a farm, and from the reminder list saved on this phone.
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
    const post = async (path, body) => {
      // No longer than 8 seconds: a phone that shows nothing in time gets its alerts taken away
      const stop = new AbortController(), t = setTimeout(() => stop.abort(), 8000);
      try {
        const res = await fetch(cfg.url + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal: stop.signal });
        return await res.json();
      } finally { clearTimeout(t); }
    };
    let msgs = null;   // null = could not ask the service
    try {
      const sub = await self.registration.pushManager.getSubscription();
      for (let i = 0; cfg.url && sub && !msgs && i < 2; i++) {
        try {
          const out = await post('/inbox', { endpoint: sub.endpoint });
          // Nothing there on the second try: the first answer may have been lost on the way, so it is not known
          if (out && Array.isArray(out.messages) && (out.messages.length || !i)) msgs = out.messages;
          else if (out) break;
        } catch (err) { if (!i) await new Promise((done) => setTimeout(done, 1000)); }
      }
    } catch (err) {}

    const d = new Date();
    const pad = (n) => (n < 10 ? '0' : '') + n;
    const today = d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
    const icon = 'farrowly-icon-180.png';
    const shown = [];
    const MO = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    const nice = (iso) => { const p = String(iso).split('-'); return p.length === 3 ? MO[+p[1] - 1] + ' ' + (+p[2]) : iso; };

    const jobs = (msgs || []).filter((m) => m.kind === 'job');
    if (jobs.length) {
      const one = jobs[0];
      const title = jobs.length === 1 ? 'New job: ' + one.text : jobs.length + ' new jobs';
      const body = jobs.length === 1
        ? [one.who ? 'For ' + one.who : '', one.by ? 'Added by ' + one.by : '', one.due ? 'Due ' + nice(one.due) : ''].filter(Boolean).join(' · ') || 'Open Farrowly to see it.'
        : jobs.map((j) => j.text).join('\n');
      shown.push(self.registration.showNotification(title, { body, tag: 'job-' + Date.now(), icon, data: { open: 'jobs' } }));
    }

    // Farm chat: "Mark: On it." or, for several at once, the last few lines
    const chats = (msgs || []).filter((m) => m.kind === 'chat');
    if (chats.length) {
      const title = chats.length === 1 ? (chats[0].by ? chats[0].by + ' in farm chat' : 'Farm chat') : chats.length + ' new chat messages';
      const body = chats.length === 1 ? chats[0].text : chats.slice(-4).map((m) => (m.by ? m.by + ': ' : '') + m.text).join('\n');
      shown.push(self.registration.showNotification(title, { body, tag: 'chat-' + Date.now(), icon, data: { open: 'chat' } }));
    }

    // The daily reminder: the days it was sent for (a late push can arrive after midnight)
    const days = [...new Set((msgs || []).filter((m) => m.kind === 'daily').map((m) => m.date || today))].sort();
    const isTest = (msgs || []).some((m) => m.kind === 'test');
    if (days.length) {
      let due = list.filter((x) => days.includes(x.date));
      if (cfg.farmId && cfg.token) {
        try {
          const out = await post('/farm/today', { farmId: cfg.farmId, token: cfg.token, days });
          // The farm's list is worked out again whenever anyone on the farm changes something, so it is
          // fresher than this phone's copy (saved when the app was last opened). Use this phone's copy only
          // when the farm has nothing for these days.
          if (out && Array.isArray(out.items) && out.items.length) due = out.items.slice();
        } catch (err) {}
      }
      const report = due.filter((x) => x.open === 'report');
      due = due.filter((x) => x.open !== 'report');
      const day = days[days.length - 1];
      if (report.length) shown.push(self.registration.showNotification(report[0].title, { body: report[0].body, tag: 'sow-report-' + day, icon, data: { open: 'report' } }));
      if (due.length === 1) shown.push(self.registration.showNotification(due[0].title, { body: (due[0].date && due[0].date < today ? 'Was due ' + nice(due[0].date) + '. ' : '') + due[0].body, tag: 'sow-due-' + day, icon }));
      else if (due.length > 1) {
        const late = days.length > 1 || day !== today;
        shown.push(self.registration.showNotification(due.length + (late ? ' reminders' : ' due today'), { body: due.map((x) => x.title).join('\n'), tag: 'sow-due-' + day, icon }));
      }
    }
    if (isTest) {
      const dueNow = list.filter((x) => x.date === today);
      shown.push(self.registration.showNotification('Notifications are working', {
        body: dueNow.length ? 'Due today: ' + dueNow.map((x) => x.title).join(', ') : 'Nothing is due today.', tag: 'sow-test', icon
      }));
    }
    // Could not ask what it was for: it may be a message, a job or a reminder, so say only that
    if (msgs === null) {
      const due = list.filter((x) => x.date === today && x.open !== 'report');
      shown.push(self.registration.showNotification('New on your farm', {
        body: 'Open Farrowly to see it.' + (due.length ? '\nDue today: ' + due.map((x) => x.title).join(', ') : ''), tag: 'sow-unknown', icon
      }));
    }
    // A phone must show something for every push. When there is nothing new (another push already
    // showed it), show one quiet note that replaces itself.
    if (!shown.length) {
      shown.push(self.registration.showNotification('Farrowly', {
        body: 'You are up to date.', tag: 'sow-quiet', icon, silent: true
      }));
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
