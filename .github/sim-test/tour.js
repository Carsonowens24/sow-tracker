// Runs INSIDE a test copy of the iPhone app on Apple's simulator (never in the real app).
// It fills the app with made-up records, opens every screen and logs "TOUR SHOT name" for the script outside to
// take a picture. Closing and reopening the app moves on to the next part.
(function () {
  var D = window.__dbg, R = document.getElementById.bind(document);
  function log(m) { console.log('TOUR ' + m); }
  window.addEventListener('error', function (e) { log('PAGE ERROR ' + e.message + ' line ' + e.lineno); });
  window.addEventListener('unhandledrejection', function (e) { log('REJECTION ' + (e.reason && e.reason.message || e.reason)); });
  function wait(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
  function shot(name) {
    var over = document.documentElement.scrollWidth - window.innerWidth;
    if (over > 1) log('TOO WIDE on ' + name + ' by ' + over);
    log('SHOT ' + name);
    // wait until the script outside says the picture is taken
    var t0 = Date.now();
    return (function again() {
      return wait(300).then(function () { return FS.readFile({ path: 'tour-ack.txt', directory: 'LIBRARY', encoding: 'utf8' }); })
        .then(function (r) { return String(r.data).trim(); }, function () { return ''; })
        .then(function (d) { if (d !== name && Date.now() - t0 < 25000) return again(); });
    })();
  }
  function tap(sel) { var e = document.querySelector(sel); if (!e) { log('MISSING ' + sel); return wait(1); } e.click(); return wait(900); }
  function iso(days) { var d = new Date(); d.setDate(d.getDate() + days); return new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 10); }
  function seed() {
    var now = Date.now(), n = 0, d = D.data, id = function () { return 'tour' + (1000 + n++); };
    var boars = ['Hang Time', 'Big Red', 'Smokestack', 'Payday', 'Iron Will'];
    for (var i = 0; i < 24; i++) {
      var sow = i % 3 === 0 ? 'Rosie ' + i : String(100 + i), bred = -10 - i * 5;
      d.sows.push({ id: id(), kind: 'sow', name: sow, breed: i % 2 ? 'Duroc cross' : 'Hampshire', born: iso(-700 - i * 10), status: 'in', updated: now, created: now });
      d.breedings.push({ id: id(), sow: sow, boar: boars[i % 5], date: iso(bred), created: now - i * 1000, updated: now });
      if (i % 2 === 0) d.heats.push({ id: id(), sow: sow, type: ['signs', 'standing', 'out'][i % 3], date: iso(bred - 1), time: '', part: 'morning', created: now - i, updated: now });
      if (i < 10) d.litters.push({ id: id(), kind: 'litter', num: String(i + 1), sire: boars[i % 5], dam: sow, line: '', males: 4 + i % 3, females: 3 + i % 4, date: iso(-5 - i * 3), notes: i % 3 ? '' : 'Good mother', created: now, updated: now });
      if (i < 8) d.jobs.push({ id: id(), kind: 'job', by: '', done: '', created: now, text: ['Wash farrowing crates', 'Order feed', 'Fix waterer in barn 2', 'Clip needle teeth'][i % 4], due: iso(i - 2), who: i % 2 ? 'Mark' : '', updated: now });
      if (i < 6) d.sales.push({ id: id(), kind: 'sale', sow: sow, amount: 250 + i * 75.5, note: 'Barrow sold at county show', date: iso(-30 - i), created: now, updated: now });
    }
    D.save(true); D.render();
  }
  function count() { var d = D.data; return ['sows', 'breedings', 'heats', 'litters', 'jobs', 'sales'].map(function (k) { return d[k].length; }).join(','); }
  var FS = window.Capacitor && Capacitor.Plugins && Capacitor.Plugins.Filesystem;
  function mark(v) {
    var o = { path: 'tour-part.txt', directory: 'LIBRARY', encoding: 'utf8' };
    if (v) { o.data = v; return FS.writeFile(o); }
    return FS.readFile(o).then(function (r) { return r.data; }, function () { return '1'; });
  }
  async function forms(n) {
    var go = [['breeding', '#manualBtn', '#cancelBtn', 'add-breeding'], ['heat', '#manualHeatBtn', '#cancelBtn', 'add-heat'], ['litters', '#manualLitterBtn', '#lCancel', 'add-litter'], ['jobs', '#manualJobBtn', '#jCancel', 'add-job']];
    for (var i = 0; i < go.length; i++) { await tap('.nav [data-go="' + go[i][0] + '"]'); await tap(go[i][1]); await shot(n + i + '-' + go[i][3]); await tap(go[i][2]); await wait(500); }
    await tap('.nav [data-go="breeding"]'); await tap('#swFarrow'); await shot(n + '4-farrowing');
    await tap('.nav [data-go="heat"]'); await tap('#swDue'); await shot(n + '5-coming-in');
    await tap('.nav [data-go="jobs"]'); await tap('#swVacc'); await shot(n + '6-vaccines');
    await tap('.nav [data-go="home"]'); await tap('#chatBtn'); await shot(n + '7-chat'); await tap('#chatClose');
  }
  async function part1() {
    var css = document.createElement('div'); css.style.cssText = 'position:fixed;padding:env(safe-area-inset-top) 0 env(safe-area-inset-bottom)'; document.body.appendChild(css);
    var c = getComputedStyle(css); log('SCREEN ' + innerWidth + 'x' + innerHeight + ' notch ' + c.paddingTop + ' home bar ' + c.paddingBottom); css.remove();
    log('PLUGINS ' + ['Filesystem', 'Share', 'LocalNotifications', 'PushNotifications', 'SpeechRecognition', 'NativePurchases'].map(function (p) { return p + '=' + !!(Capacitor.isPluginAvailable(p) && Capacitor.Plugins[p]); }).join(' '));
    await shot('01-first-launch');
    seed(); await wait(1500);
    var tabs = ['home', 'breeding', 'heat', 'litters', 'jobs'];
    for (var i = 0; i < tabs.length; i++) {
      await tap('.nav [data-go="' + tabs[i] + '"]'); window.scrollTo(0, 0); await shot('1' + i + '-' + tabs[i]);
      window.scrollTo(0, 1e6); await wait(500); await shot('1' + i + '-' + tabs[i] + '-bottom'); window.scrollTo(0, 0);
    }
    await tap('.nav [data-go="home"]'); await tap('#menuBtn'); await shot('20-menu');
    await tap('#drawerClose');
    var panels = ['herd', 'backup', 'logo', 'sharing', 'settings', 'reminders', 'about'];
    for (var j = 0; j < panels.length; j++) {
      await tap('#menuBtn'); await tap('.menuitem[data-panel="' + panels[j] + '"]'); await wait(700); await shot('2' + (j + 1) + '-' + panels[j]);
      if (panels[j] === 'herd') await tap('#herdClose');   // My herd is its own screen on top of Options
      await tap('#drawerClose'); await wait(500);
    }
    await forms('3');
    var sp = Capacitor.Plugins.SpeechRecognition;
    await sp.available().then(function (r) { log('SPEECH available ' + JSON.stringify(r)); }, function (e) { log('SPEECH ' + e.message); });
    await Capacitor.Plugins.LocalNotifications.checkPermissions().then(function (r) { log('NOTIFY permission ' + JSON.stringify(r)); }, function (e) { log('NOTIFY ' + e.message); });
    log('SAVED ' + count()); await wait(1500); await mark('2'); log('NEXT');
  }
  async function part2() {
    log('REOPENED ' + count()); await shot('40-dark-home'); await forms('6'); await tap('.nav [data-go="home"]'); await tap('#menuBtn'); await tap('.menuitem[data-panel="archives"]'); await shot('68-archives');
    // act out iOS clearing the web storage: only the app's own file is left
    await mark('3'); await wait(1000); localStorage.clear(); log('NEXT');
  }
  async function part3() {
    log('AFTER STORAGE CLEARED ' + count()); await shot('41-recovered'); 
    // quick save and immediate close
    D.data.jobs.push({ id: 'tourlast', kind: 'job', by: '', done: '', created: Date.now(), text: 'Saved right before closing', due: '', who: '', updated: Date.now() }); D.save(true);
    await mark('4'); log('NEXT');
  }
  async function part4() {
    log('AFTER QUICK CLOSE ' + count() + ' last=' + D.data.jobs.some(function (j) { return j.id === 'tourlast'; }));
    Capacitor.Plugins.LocalNotifications.requestPermissions().catch(function () {}); await shot('50-ask-notifications');
    log('DONE');
  }
  setTimeout(function () {
    mark().then(function (p) { log('PART ' + p); return ({ '1': part1, '2': part2, '3': part3, '4': part4 })[String(p).trim()](); }).catch(function (e) { log('FAILED ' + (e && e.message)); log('DONE'); });
  }, 2500);
})();
