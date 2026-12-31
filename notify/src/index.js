// Sow Tracker online service: notifications, and farm accounts that keep a farm's records in step across its phones.
//
// What it stores for each phone: the phone's push address, its time zone, and a
// list of DATES on which something is due. The phone itself fills in the details when the notification
// arrives. An iPhone app sets its own reminders and says which days it has; only for days it does not have
// yet (something the crew added while its app was closed) are the farm's reminder words sent to it.
//
// Once an hour it checks each phone: if today (in that phone's time zone) is on
// its list and it is the reminder hour (8 AM) or later, it sends one silent "wake up" push. The app
// on the phone then shows the notification with the sow details.

import { DurableObject } from 'cloudflare:workers';
import { verifyAppleJWS, farmAccountToken, verifyAppleId, revokeAppleId, checkAppleKey } from './apple.js';
import { starWords } from './words.js';

// The web app, and the iPhone app (which loads the same app from capacitor://localhost)
const ALLOWED_ORIGINS = ['https://carsonowens24.github.io', 'capacitor://localhost'];
const CONTACT = 'https://carsonowens24.github.io/sow-tracker/';
const MAX_PHONES = 100000;   // phones with notifications turned on, across all farms
const MAX_DATES = 400;

/* ---------- small helpers ---------- */
const enc = new TextEncoder();
function b64url(bytes) {
  let s = '';
  new Uint8Array(bytes).forEach((b) => { s += String.fromCharCode(b); });
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function fromB64url(text) {
  const bin = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
// Cut to a length without splitting an emoji in half
function cutAt(t, n) { return String(t || '').slice(0, n).replace(/[\ud800-\udbff]$/, ''); }
async function hash(text) {
  return b64url(await crypto.subtle.digest('SHA-256', enc.encode(text))).slice(0, 32);
}
// The iPhone app's address with Apple's push service: "apns:" and the device token Apple gave the phone
function isApns(url) { return typeof url === 'string' && /^apns:[0-9a-f]{64,200}$/.test(url); }
function validEndpoint(url) {
  if (isApns(url)) return true;
  try {
    const u = new URL(url);
    // Only the real push services: Apple, Google (Chrome), Mozilla (Firefox) and Microsoft (Edge)
    return u.protocol === 'https:' && !u.port && (['web.push.apple.com', 'fcm.googleapis.com', 'updates.push.services.mozilla.com'].includes(u.hostname)
      || /^[a-z0-9-]+\.notify\.windows\.com$/.test(u.hostname));
  } catch (e) { return false; }
}
function localNow(tz) {
  // Today's date and hour in the phone's own time zone
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', hourCycle: 'h23'
  }).formatToParts(new Date());
  const get = (t) => parts.find((p) => p.type === t).value;
  return { date: `${get('year')}-${get('month')}-${get('day')}`, hour: Number(get('hour')) };
}
function validZone(tz) {
  try { new Intl.DateTimeFormat('en-US', { timeZone: tz }); return true; } catch (e) { return false; }
}

// A short code for one reminder, the same as remCode in index.html: an iPhone says which reminders it has set for each day
function remCode(t) { let h = 5381; t = String(t); for (let i = 0; i < t.length; i++) h = (h * 33 ^ t.charCodeAt(i)) >>> 0; return h.toString(36); }

/* ---------- storage and sending (one shared object) ---------- */
const FARM_PHONES_MAX = 300;   // phones with notifications on, per farm
const GIVE_UP_STATUS = [400, 403, 404, 410, 413];   // the push service will never take this phone again
const MAX_FAILS = 72;          // about 3 days of failed hourly tries, then the phone is dropped (it signs up again when the app opens)
const UNREAD_MS = 3 * 60000;        // a push not collected by the phone after this long did not reach it
const PUSH_BATCH = 50;              // pushes sent at the same time
const SUB_EXPIRE = 90 * 86400000;   // a phone whose app has not checked in for 90 days is dropped (it signs up again when opened)
const NEW_PHONES_PER_IP = 30;       // new phones signing up for notifications from one address, per hour (a whole crew on farm Wi-Fi fits)
const PHONES_PER_MEMBER = 5;        // phones per person on a farm; the oldest drops off the farm
// One key per address for counting. IPv6 addresses are counted by their first half (one home or phone network).
function ipKey(ip) {
  ip = String(ip || 'local');
  if (!ip.includes(':')) return ip;
  const [left, right] = ip.toLowerCase().split('::'), a = left ? left.split(':') : [];
  if (right !== undefined) { const b = right ? right.split(':') : []; while (a.length + b.length < 8) a.push('0'); a.push(...b); }     // "2001:db8::1" written out in full
  return a.slice(0, 4).map((x) => x.replace(/^0+(?=.)/, '')).join(':');
}
// Counts per address in a time slot, without letting the table grow without end (the oldest are dropped).
function countTry(map, key, slot, max, add) {
  let t = map.get(key);
  if (!t || t.slot !== slot) { t = { slot, n: 0 }; map.delete(key); map.set(key, t); }
  if (add) t.n++;
  if (map.size > 20000) { let i = 0; for (const k of map.keys()) { if (i++ >= 2000) break; map.delete(k); } }
  return t.n > max;
}
export class Store extends DurableObject {
  // The service's identity for push providers. Made once, then reused.
  async keys() {
    let k = await this.ctx.storage.get('vapid');
    if (!k) {
      const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
      k = {
        privateKey: b64url(await crypto.subtle.exportKey('pkcs8', pair.privateKey)),
        publicKey: b64url(await crypto.subtle.exportKey('raw', pair.publicKey))
      };
      await this.ctx.storage.put('vapid', k);
    }
    return k;
  }
  async publicKey() { return (await this.keys()).publicKey; }
  async setIndex(k, v) { await this.ctx.storage.put('ix:' + k, v); }
  async getIndex(k) { return (await this.ctx.storage.get('ix:' + k)) || null; }
  async delIndex(k) { await this.ctx.storage.delete('ix:' + k); }

  // Chat messages people reported. They are kept here and emailed to support (MAIL_TO) as soon as email is set up.
  async addReport(rep, photo) {
    const key = String(Date.now()).padStart(15, '0') + ':' + randomCode(4);
    const parts = photo ? photoParts(photo) : [];
    for (let i = 0; i < parts.length; i++) await this.ctx.storage.put('rph:' + key + ':' + i, parts[i]);
    await this.ctx.storage.put('report:' + key, parts.length ? { ...rep, photo: parts.length } : rep);
    const all = [...(await this.ctx.storage.list({ prefix: 'report:' })).entries()];
    for (const [k, v] of all.slice(0, Math.max(0, all.length - 500))) { await this.dropReportPhoto(k, v); await this.ctx.storage.delete(k); }
    const pics = all.filter(([, v]) => v.photo);
    for (const [k, v] of pics.slice(0, Math.max(0, pics.length - REPORT_PHOTOS))) { await this.dropReportPhoto(k, v); await this.ctx.storage.put(k, { ...v, photo: 0 }); }
    return this.mailReports();
  }
  async dropReportPhoto(k, v) { for (let i = 0; i < (v.photo || 0); i++) await this.ctx.storage.delete('rph:' + k.slice(7) + ':' + i); }
  async mailReports() {
    const env = this.env || {};
    if (!canMail(env) || !env.MAIL_TO) return false;
    for (const [k, r] of await this.ctx.storage.list({ prefix: 'report:', limit: 20 })) {
      const text = 'Farm: ' + r.farm + ' (' + r.farmId + ')\nMessage from: ' + r.by + '\nSent: ' + new Date(r.at).toISOString() + '\nReported by: ' + r.from + '\n\n' + r.text;
      let pic = '';
      for (let i = 0; i < (r.photo || 0); i++) pic += (await this.ctx.storage.get('rph:' + k.slice(7) + ':' + i)) || '';
      if (!(await sendMail(env, env.MAIL_TO, 'Reported chat message', text, null, pic))) return false;
      await this.dropReportPhoto(k, r);
      await this.ctx.storage.delete(k);
    }
    return true;
  }

  // Which phones belong to which farm: fs:<farm fingerprint> -> list of sub ids
  async farmSubs(fp) { return fp ? ((await this.ctx.storage.get('fs:' + fp)) || []) : []; }
  async setFarmSubs(fp, ids) { if (ids.length) await this.ctx.storage.put('fs:' + fp, ids); else await this.ctx.storage.delete('fs:' + fp); }
  async tagSub(id, oldFp, newFp, member) {
    if (oldFp && oldFp !== newFp) await this.setFarmSubs(oldFp, (await this.farmSubs(oldFp)).filter((x) => x !== id));
    if (newFp) {
      let ids = await this.farmSubs(newFp);
      if (!ids.includes(id)) {
        // One person can have a few phones on the farm; past that their oldest one drops off the farm
        if (member) {
          const mine = [];
          for (const x of ids) { const s = await this.ctx.storage.get(x); if (s && s.member === member) mine.push([x, s]); }
          mine.sort((a, b) => (a[1].seen || 0) - (b[1].seen || 0));
          while (mine.length >= PHONES_PER_MEMBER) {
            const [oid, osub] = mine.shift();
            osub.farm = ''; osub.member = '';
            await this.ctx.storage.put(oid, osub);
            ids = ids.filter((x) => x !== oid);
          }
        }
        if (ids.length >= FARM_PHONES_MAX) { await this.setFarmSubs(newFp, ids); return false; }
        ids.push(id); await this.setFarmSubs(newFp, ids);
      }
    }
    return true;
  }

  // farm: { fp, member } when the phone proved it is on a farm (its farm token was checked), else null.
  // jobs / chat: whether this phone wants a notification when someone adds a job / sends a chat message.
  // more: { ids: the reminders an iPhone has set for each day, hide: people hidden in chat, was: this phone's address until now }
  async saveSub(endpoint, dates, tz, hour, farm, jobs, chat, ip, have, more = {}) {
    const id = 'sub:' + await hash(endpoint);
    let existing = await this.ctx.storage.get(id);
    const fresh = !existing;
    // A new address for a phone that had one: what was sent to it already goes along, so nothing comes twice
    if (more.was && more.was !== endpoint) {
      const wid = 'sub:' + await hash(more.was), old = (await this.ctx.storage.get(wid)) || (await this.ctx.storage.get('dead:' + wid.slice(4)));
      if (old && typeof old === 'object' && fresh) {
        existing = { farm: '', lastSent: old.lastSent || '', crewSent: old.crewSent || 0, crewGot: old.crewGot || 0, moved: Date.now() };
      }
      await this.removeSub(more.was);
    }
    if (fresh) {
      // A brake on one address signing up lots of made-up phones
      this.newByIp = this.newByIp || new Map();
      if (countTry(this.newByIp, ipKey(ip), Math.floor(Date.now() / 3600000), NEW_PHONES_PER_IP, true)) return 'slow';
      const count = (await this.ctx.storage.get('subCount')) || (await this.ctx.storage.list({ prefix: 'sub:' })).size;
      if (count >= MAX_PHONES) return false;
      await this.ctx.storage.put('subCount', count + 1);
    }
    const fp = farm ? farm.fp : '';
    if (!(await this.tagSub(id, existing ? existing.farm || '' : '', fp, farm ? farm.member : ''))) return false;
    // The iPhone app: keep the reminders worked out for it by the farm, except those it has set itself
    const words = isApns(endpoint) && have && existing && existing.farm === fp && existing.words ? existing.words : {}, ids = more.ids || null;
    if (isApns(endpoint)) {
      for (const d of have || []) {
        const left = ids && Array.isArray(words[d]) ? words[d].filter((x) => !(ids[d] || []).includes(x.c)) : [];
        if (left.length) words[d] = left; else delete words[d];
      }
      dates = have ? Object.keys(words).sort() : [];
    }
    const dead = await this.ctx.storage.get('dead:' + id.slice(4));
    await this.ctx.storage.put(id, { ...(isApns(endpoint) ? { have: have || null, words, ...(ids ? { ids, idsAt: Date.now() } : {}) } : {}), ...(more.hide && more.hide.length ? { hide: more.hide } : {}), ...(farm && farm.key ? { key: farm.key } : {}),
      ...(dead ? { dead: true } : {}), ...(existing && existing.moved ? { moved: existing.moved } : {}),
      endpoint, dates, tz, hour, farm: fp, member: farm ? farm.member : '', jobs: jobs !== false, chat: chat !== false, seen: Date.now(),
      lastSent: existing ? existing.lastSent : '', lastStatus: existing ? existing.lastStatus || 0 : 0, fails: 0,
      crewSent: existing ? existing.crewSent || 0 : 0, crewGot: existing ? existing.crewGot || 0 : 0,
      inbox: existing && existing.inbox ? existing.inbox : [] });
    return true;
  }
  // Someone signed out one or more of their phones: those phones stop getting the farm's chat and jobs at once.
  // keys: the farm keys that person still has. An alert address from before addresses carried their key is let go
  // too when strict (the phone they are holding signs up again by itself).
  async keepKeys(fp, member, keys, strict) {
    const keep = [];
    for (const id of await this.farmSubs(fp)) {
      const sub = await this.ctx.storage.get(id);
      if (!sub) continue;
      if (sub.member !== member || keys.includes(sub.key) || (!sub.key && !strict)) { keep.push(id); continue; }
      sub.farm = ''; sub.member = ''; delete sub.key;
      if (sub.words) { sub.words = {}; sub.dates = []; }
      sub.inbox = (sub.inbox || []).filter((m) => m.kind !== 'chat' && m.kind !== 'job');
      await this.ctx.storage.put(id, sub);
    }
    await this.setFarmSubs(fp, keep);
  }
  async dropSub(id, sub) {
    await this.ctx.storage.delete(id);
    if (sub && sub.farm) await this.tagSub(id, sub.farm, '');
    const count = (await this.ctx.storage.get('subCount')) || 1;
    await this.ctx.storage.put('subCount', Math.max(0, count - 1));
  }
  // The website version should get a new alert address: the push service refused this one, or it took a message
  // minutes ago that the phone never came to collect (a phone that got the push asks /inbox right away)
  async needsNew(endpoint) {
    const h = await hash(endpoint);
    if (await this.ctx.storage.get('dead:' + h)) return true;
    if (isApns(endpoint)) return false;
    const sub = await this.ctx.storage.get('sub:' + h);
    return !!sub && sub.lastStatus >= 200 && sub.lastStatus < 300 && (sub.inbox || []).some((m) => Date.now() - (m.at || 0) > UNREAD_MS);
  }
  async removeSub(endpoint) {
    const id = 'sub:' + await hash(endpoint);
    await this.ctx.storage.delete('dead:' + id.slice(4));
    const sub = await this.ctx.storage.get(id);
    if (sub) await this.dropSub(id, sub);
  }
  // A member left or was removed, or the farm was deleted (members = null): their phones stop getting the farm's
  // chat and jobs, and messages waiting for them are thrown away.
  async clearFarm(fp, members) {
    const keep = [];
    for (const id of await this.farmSubs(fp)) {
      const sub = await this.ctx.storage.get(id);
      if (!sub) continue;
      if (members && !members.includes(sub.member)) { keep.push(id); continue; }
      sub.farm = ''; sub.member = '';
      if (sub.words) { sub.words = {}; sub.dates = []; }        // the farm's sow reminders that were waiting to go out
      sub.inbox = (sub.inbox || []).filter((m) => m.kind !== 'chat' && m.kind !== 'job');
      await this.ctx.storage.put(id, sub);
    }
    await this.setFarmSubs(fp, keep);
  }
  // Reminder dates worked out for each member of a farm (by any phone on the farm, with that member's own
  // notification settings), so a phone gets its reminders even when the app has not been opened lately.
  async setFarmDates(fp, byMember, wordsOf) {
    for (const id of await this.farmSubs(fp)) {
      const sub = await this.ctx.storage.get(id);
      if (!sub || !byMember[sub.member]) continue;
      const today = localNow(sub.tz).date;     // this phone's own today (the list may include yesterday for phones behind)
      if (isApns(sub.endpoint)) {
        // An iPhone shows its own reminders. Only days it has not set are sent (app versions before 40 do not say which: none)
        const words = {}, all = (wordsOf && wordsOf[sub.member]) || {};
        if (sub.have) Object.keys(all).sort().filter((d) => d >= today).slice(0, 130).forEach((d) => {
          if (!sub.have.includes(d)) { words[d] = all[d]; return; }
          if (!sub.ids) return;                            // an app version that does not say which reminders it has
          // A day the phone has already: only what came up after the phone last looked, and that it does not have
          const had = sub.ids[d] || [], waiting = Array.isArray((sub.words || {})[d]) ? sub.words[d].map((x) => x.c) : [];
          const more = all[d].filter((x) => !had.includes(x.c) && (x.first > (sub.idsAt || 0) || waiting.includes(x.c)));
          if (more.length) words[d] = more;
        });
        sub.words = words;
        sub.dates = Object.keys(words).sort();
      } else sub.dates = byMember[sub.member].filter((d) => d >= today);
      await this.ctx.storage.put(id, sub);
    }
  }

  // The iPhone app: a notification straight from Apple's push service, with the words in it
  // (the App Store app has no background page to fill them in). Needs the APNs key saved as secrets
  // APNS_KEY (the .p8 file's text), APNS_KEY_ID and APNS_TEAM_ID; without them nothing is sent (status 'nokey').
  async apnsToken() {
    const env = this.env || {};
    if (!env.APNS_KEY || !env.APNS_KEY_ID || !env.APNS_TEAM_ID) return '';
    // Apple wants the sign-in token renewed under an hour, but not more often than every 20 minutes. It is
    // kept in storage too, because this object is unloaded from memory when nothing happens for a while.
    const mark = env.APNS_KEY_ID + '|' + env.APNS_TEAM_ID + '|' + (await hash(String(env.APNS_KEY)));
    if (!this.apnsJwt) this.apnsJwt = (await this.ctx.storage.get('apnsJwt')) || null;
    if (this.apnsJwt && this.apnsJwt.mark === mark && Date.now() - this.apnsJwt.at < 45 * 60000) return this.apnsJwt.token;
    if (!this.apnsMaking) this.apnsMaking = this.newApnsToken(env, mark).finally(() => { this.apnsMaking = null; });
    return this.apnsMaking;
  }
  async newApnsToken(env, mark) {
    const pem = String(env.APNS_KEY).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
    const key = await crypto.subtle.importKey('pkcs8', Uint8Array.from(atob(pem), (c) => c.charCodeAt(0)), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const head = b64url(enc.encode(JSON.stringify({ alg: 'ES256', kid: env.APNS_KEY_ID })));
    const body = b64url(enc.encode(JSON.stringify({ iss: env.APNS_TEAM_ID, iat: Math.floor(Date.now() / 1000) })));
    const sig = b64url(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(head + '.' + body)));
    this.apnsJwt = { token: head + '.' + body + '.' + sig, at: Date.now(), mark };
    await this.ctx.storage.put('apnsJwt', this.apnsJwt);
    return this.apnsJwt.token;
  }
  async pushApns(endpoint, msgs) {
    const jwt = await this.apnsToken();
    if (!jwt) return 'nokey';
    const m = (msgs && msgs.length ? msgs[msgs.length - 1] : { kind: 'test' });
    const more = msgs && msgs.length > 1 ? msgs.length - 1 : 0;
    // Cut to a length without splitting an emoji in half
    const clip = (t, n) => { t = String(t || ''); return t.length > n ? t.slice(0, n - 1).replace(/[\ud800-\udbff]$/, '') + '\u2026' : t; };
    let title = 'Farrowly', text = 'Open the app to see what is new.';
    if (m.kind === 'chat') { title = m.by ? clip(m.by, 40) + ' in farm chat' : 'Farm chat'; text = clip(m.text, 180); }
    else if (m.kind === 'job') { title = 'New job' + (m.by ? ' from ' + clip(m.by, 40) : ''); text = clip(m.text, 160) + (m.who ? ' (for ' + clip(m.who, 40) + ')' : ''); }
    else if (m.kind === 'test') { title = 'Farrowly test'; text = 'Alerts from your farm are working on this phone.'; }
    else if (m.kind === 'daily') { if (m.title) { title = clip(m.title, 100); text = clip(m.body, 600); } else text = 'You have reminders today. Open the app to see them.'; }
    if (more && msgs.every((x) => x.kind === 'job')) { title = msgs.length + ' new jobs' + (msgs.every((x) => x.by === m.by) && m.by ? ' from ' + clip(m.by, 40) : ''); text = clip(msgs.map((x) => clip(x.text, 80)).join('\n'), 400); }
    // Several chat messages at once: each line says who wrote it
    else if (more && msgs.every((x) => x.kind === 'chat')) { title = msgs.length + ' new chat messages'; text = clip(msgs.slice(-4).map((x) => (x.by ? clip(x.by, 40) + ': ' : '') + clip(x.text, 120)).join('\n'), 500); }
    else if (more) text += ' (+' + more + ' more)';
    const res = await fetch((this.env.APNS_HOST || 'https://api.push.apple.com') + '/3/device/' + endpoint.slice(5), {
      method: 'POST',
      headers: {
        authorization: 'bearer ' + jwt, 'apns-topic': BUNDLE_ID, 'apns-push-type': 'alert', 'apns-priority': '10',
        'apns-expiration': String(Math.floor(Date.now() / 1000) + 43200), 'content-type': 'application/json'
      },
      body: JSON.stringify({ aps: { alert: { title, body: text }, sound: 'default', 'thread-id': m.kind || 'farm' }, kind: m.kind || '', ...(m.open ? { open: m.open } : {}) })
    });
    let why = '';
    if (res.status >= 400) { try { why = (await res.json()).reason || ''; } catch (e) {} this.apnsWhy = why; }
    // A refused sign-in token: make a new one for the next try (not more than once in 20 minutes)
    if (res.status === 403 && this.apnsJwt && this.apnsJwt.token === jwt && Date.now() - this.apnsJwt.at > 20 * 60000) { this.apnsJwt = null; await this.ctx.storage.delete('apnsJwt'); }
    // Only these mean the phone's address is no good. Anything else is about this one message or a passing problem.
    if (res.status === 410 || (res.status === 400 && (why === 'BadDeviceToken' || why === 'DeviceTokenNotForTopic'))) return 410;
    return res.status === 400 || res.status === 413 ? 'bad message' : res.status;
  }
  // Send one empty push (web), or a full notification (iPhone app). Returns the provider's HTTP status.
  async push(endpoint, msgs) {
    if (isApns(endpoint)) return this.pushApns(endpoint, msgs);
    const k = await this.keys();
    const key = await crypto.subtle.importKey('pkcs8', fromB64url(k.privateKey), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const head = b64url(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
    const body = b64url(enc.encode(JSON.stringify({
      aud: new URL(endpoint).origin,
      exp: Math.floor(Date.now() / 1000) + 12 * 3600,
      sub: CONTACT
    })));
    const sig = b64url(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(head + '.' + body)));
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: {
        Authorization: `vapid t=${head}.${body}.${sig}, k=${k.publicKey}`,
        TTL: '43200',
        Urgency: 'high'
      }
    });
    return res.status;
  }
  // Put messages in one phone's inbox, push to it, and note how it went. Returns true when the push service took it.
  // The phone's record is read fresh before each change (the push itself takes time, and the phone may
  // change its settings or turn notifications off meanwhile), so nothing it did is overwritten.
  // after(sub): an extra change to make once the push went through.
  async pushTo(id, msgs, after) {
    let sub = await this.ctx.storage.get(id);
    if (!sub) return false;
    const apns = isApns(sub.endpoint);
    let send = msgs || [];
    if (apns) {
      // Messages Apple did not take earlier go along with this one
      const late = (sub.inbox || []).filter((m) => m.wait && Date.now() - m.wait < 12 * 3600000);
      sub.inbox = [];
      send = late.map((m) => ({ ...m, wait: 0 })).concat(send);
      if (!send.length) { await this.ctx.storage.put(id, sub); return false; }
    }
    send.forEach((m) => this.addToInbox(sub, m));
    if (send.length) await this.ctx.storage.put(id, sub);
    let status = 0, why = '';
    for (let go = 0; go < 2; go++) {
      why = '';
      try { status = await this.push(sub.endpoint, apns ? send : msgs && msgs.length ? msgs : sub.inbox); } catch (e) { status = 0; why = String(e && e.message || e).slice(0, 200); console.log('push failed:', why); }
      if (!(status === 0 || (apns && status === 403) || status === 429 || status >= 500)) break;
      if (!go) await new Promise((r) => setTimeout(r, 2500));       // a passing problem at the push service: once more in a moment
    }
    sub = await this.ctx.storage.get(id);
    if (!sub) return false;                      // turned off while the push was on its way
    sub.lastError = why;
    if (status === 'nokey') { sub.lastError = 'nokey'; await this.ctx.storage.put(id, sub); return false; }   // iPhone alerts not set up on the service yet: keep the phone, count nothing
    if (status === 'bad message') { sub.lastError = 'apple refused the message: ' + (this.apnsWhy || '?'); sub.lastStatus = 400; sub.inbox = []; await this.ctx.storage.put(id, sub); return false; }
    // Still not taken: kept, and sent with the next message or at the next hourly check
    if (apns && !(status >= 200 && status < 300)) sub.inbox = send.filter((m) => m.kind !== 'test' && m.kind !== 'daily').map((m) => ({ ...m, wait: m.at || Date.now(), at: m.at || Date.now() })).slice(-20);
    sub.lastStatus = status;
    this.lastPushStatus = status;
    const ok = status >= 200 && status < 300;
    // Apple refusing the service's own push key (403) is not the phone's fault: keep the phone
    if (isApns(sub.endpoint) && status === 403) { sub.lastError = 'apple refused the push key: ' + (this.apnsWhy || '?'); await this.ctx.storage.put(id, sub); return false; }
    if (GIVE_UP_STATUS.includes(status) || (!ok && (sub.fails || 0) + 1 >= MAX_FAILS)) {
      await this.dropSub(id, sub);
      // The website version keeps handing in the address it has: remember that this one is dead, so the app is told to get a new one
      if (apns ? status === 410 : [400, 403, 404, 410].includes(status)) await this.ctx.storage.put('dead:' + id.slice(4), { at: Date.now(), lastSent: sub.lastSent || '', crewSent: sub.crewSent || 0, crewGot: sub.crewGot || 0 });
      return false;
    }
    sub.fails = ok ? 0 : (sub.fails || 0) + 1;
    if (ok && isApns(sub.endpoint)) sub.inbox = [];   // the words went in the notification itself
    if (ok && sub.dead) { delete sub.dead; await this.ctx.storage.delete('dead:' + id.slice(4)); }     // it works after all
    if (ok && after) after(sub);
    if (ok && send.some((m) => m.kind === 'chat' || m.kind === 'job')) sub.crewSent = Date.now();
    await this.ctx.storage.put(id, sub);
    return ok;
  }

  // Each push is an empty "wake up". The phone then asks /inbox what it was for:
  // the daily reminder, a test, or new jobs from another phone on the farm.
  addToInbox(sub, msg) {
    const box = sub.inbox || [];
    if (msg.kind === 'daily' && box.some((m) => m.kind === 'daily' && m.date === msg.date)) return;   // one per day
    // Keep the newest 20, but never let chat push out a daily reminder that has not been read
    let next = box.concat([msg.at ? msg : { ...msg, at: Date.now() }]);
    while (next.length > 20) {
      const i = next.findIndex((m) => m.kind !== 'daily');
      next.splice(i >= 0 ? i : 0, 1);
    }
    sub.inbox = next;
  }
  async takeInbox(endpoint) {
    const id = 'sub:' + await hash(endpoint);
    const sub = await this.ctx.storage.get(id);
    if (!sub) return [];
    const msgs = sub.inbox || [];
    sub.inbox = [];
    if (msgs.some((m) => m.kind === 'chat' || m.kind === 'job')) sub.crewGot = Date.now();
    await this.ctx.storage.put(id, sub);
    return msgs;
  }
  // Tell the other phones on a farm about new jobs, or a chat message (kind 'chat').
  // Only phones of current members get them; each phone's own on/off choice for that kind is respected.
  async notifyFarm(fp, items, exceptEndpoint, kind, members) {
    if (!fp || !items.length) return 0;
    const optIn = kind === 'chat' ? 'chat' : 'jobs';
    let sent = 0;
    const targets = [];
    for (const id of await this.farmSubs(fp)) {
      const sub = await this.ctx.storage.get(id);
      if (!sub || sub.farm !== fp) continue;
      if (members && !members.includes(sub.member)) continue;
      if (sub[optIn] === false || sub.endpoint === exceptEndpoint) continue;
      if (kind === 'chat' && items.every((j) => (sub.hide || []).includes(j.byId))) continue;     // this phone hid the person who wrote it
      targets.push(id);
    }
    const msgs = items.map((j) => (kind === 'chat' ? { kind: 'chat', text: j.text, by: j.by } : { kind: 'job', text: j.text, by: j.by, due: j.due, who: j.who }));
    for (let i = 0; i < targets.length; i += PUSH_BATCH) {
      const res = await Promise.all(targets.slice(i, i + PUSH_BATCH).map((id) => this.pushTo(id, msgs)));
      sent += res.filter(Boolean).length;
    }
    return sent;
  }
  async lastTestWhy() { return this.lastTestError || ''; }
  async test(endpoint) {
    const id = 'sub:' + await hash(endpoint);
    const sub = await this.ctx.storage.get(id);
    if (!sub) return 404;
    this.lastPushStatus = 0;
    await this.pushTo(id, [{ kind: 'test' }]);
    const after = await this.ctx.storage.get(id);
    this.lastTestError = after ? after.lastError || '' : '';
    return after ? after.lastStatus : (this.lastPushStatus || 410);
  }

  // What the service has on file for one phone, so the app can show whether reminders are set up right.
  async info(endpoint) {
    const sub = await this.ctx.storage.get('sub:' + await hash(endpoint));
    const lastCheck = (await this.ctx.storage.get('lastCheck')) || 0;
    const apns = isApns(endpoint), env = this.env || {}, ready = !apns || !!(env.APNS_KEY && env.APNS_KEY_ID && env.APNS_TEAM_ID);
    const dead = !!(await this.ctx.storage.get('dead:' + (await hash(endpoint))));      // the push service said this address is no good
    if (!sub) return { found: false, lastCheck, ready, dead };
    const now = localNow(sub.tz);
    const upcoming = sub.dates.filter((d) => d >= now.date);
    return {
      found: true, lastCheck, ready, dead, moved: sub.moved || 0, tz: sub.tz, hour: sub.hour, today: now.date, hourNow: now.hour,
      count: upcoming.length, next: upcoming[0] || '', dueToday: upcoming[0] === now.date,
      sentToday: sub.lastSent === now.date, lastStatus: sub.lastStatus || 0, fails: sub.fails || 0, onFarm: !!sub.farm,
      crewSent: sub.crewSent || 0, crewGot: sub.crewGot || 0, crewWaiting: (sub.inbox || []).filter((m) => m.kind === 'chat' || m.kind === 'job').length
    };
  }

  // Runs every hour.
  // Phones are read a page at a time and pushed to 50 at once, so a big list finishes well within the hour.
  async sendDue() {
    await this.ctx.storage.put('lastCheck', Date.now());
    let sent = 0, total = 0, after = '';
    for (;;) {
      const page = await this.ctx.storage.list(after ? { prefix: 'sub:', startAfter: after, limit: 1000 } : { prefix: 'sub:', limit: 1000 });
      if (!page.size) break;
      const due = [], late = [];
      for (const [id, sub] of page) {
        after = id; total++;
        // Phones whose app has not checked in for a long time (or made-up ones) are dropped
        if (!sub.seen) { sub.seen = Date.now(); await this.ctx.storage.put(id, sub); }
        else if (Date.now() - sub.seen > SUB_EXPIRE) { await this.dropSub(id, sub); total--; continue; }
        if (isApns(sub.endpoint) && (sub.inbox || []).some((m) => m.wait)) late.push(id);
        const now = localNow(sub.tz);
        if (isApns(sub.endpoint) && !(sub.words && sub.words[now.date])) continue;     // an iPhone shows its own reminders
        if (now.hour < sub.hour || sub.lastSent === now.date || !sub.dates.includes(now.date)) continue;
        due.push([id, now.date, sub.words && sub.words[now.date] ? dayWords(sub.words[now.date]) : null]);
      }
      for (let i = 0; i < late.length; i += PUSH_BATCH) await Promise.all(late.slice(i, i + PUSH_BATCH).map((id) => this.pushTo(id, [])));
      for (let i = 0; i < due.length; i += PUSH_BATCH) {
        const res = await Promise.all(due.slice(i, i + PUSH_BATCH).map(([id, date, words]) => this.pushTo(id, [{ kind: 'daily', date, ...(words || {}) }], (sub) => {
          sub.lastSent = date;
          sub.dates = sub.dates.filter((d) => d >= date);
          if (sub.words) delete sub.words[date];
        })));
        sent += res.filter(Boolean).length;
      }
      if (page.size < 1000) break;
    }
    await this.ctx.storage.put('subCount', total);
    try { await this.mailReports(); } catch (e) {}
    return sent;
  }
}

// One notification for a day's reminders. (Before version 57 the words were kept ready made.)
function dayWords(l) {
  if (!Array.isArray(l)) return l;
  return l.length === 1 ? { title: l[0].title, body: l[0].body, open: l[0].open || '' }
    : { title: l.length + ' reminders today', body: l.slice(0, 8).map((x) => x.title.slice(0, 60)).join('\n'), open: l.some((x) => x.open === 'report') ? 'report' : '' };
}

/* ---------- sharing between phones (one object per farm) ---------- */
// Phones that know the same share code keep one combined set of records here.
// For each record the newest change wins (shots, doses and sow details are put together, see PARTS), and a deleted record is remembered as
// deleted so it does not come back from another phone.
const MAX_RECORDS = 20000;        // what an old app version may send in one go
const MAX_LIVE = 200000;          // records a farm can hold (archived ones count, deleted ones do not)
const WHOLE_BACKUP = 60000;       // the biggest backup sent in one reply, to old app versions; newer ones get it in parts
const MAX_STORED = 500000;        // records plus remembered deletions
const MAX_UPLOAD = 3000;          // records in one request from a phone
const PAGE_RECORDS = 2000;        // records sent back in one reply
const PAGE_BYTES = 3000000;       // about 3 MB per reply
const FUTURE_SLACK = 600000;      // a change stamped more than 10 minutes ahead of the service's clock is refused
const MAX_RECORD_BYTES = 16000;    // one record (a herd vaccination with many reminders and doses is the biggest)
const MAX_LOGO_CHARS = 120000;    // a farm logo, about 88 KB as a picture (fits one stored value)
const MAX_PHOTO_CHARS = 600000;   // one photo in the farm chat, about 450 KB (phones shrink them to less than this)
const PHOTO_PART = 120000;        // a photo is stored in pieces of this many characters
const REPORT_PHOTOS = 40;         // photos kept with reported messages
const MAX_BODY_BYTES = 8000000;    // one request
const REC_DATES = ['date', 'due', 'farrowed', 'settled', 'crated', 'weaned', 'born'];
const REC_TEXT = ['sow', 'boar', 'name', 'text', 'dam', 'sire', 'num', 'note', 'notes', 'by', 'who', 'what', 'breed', 'status', 'tab', 'time', 'part', 'type', 'kind', 'line', 'givenFor', 'arch', 'farArch', 'mode', 'repeat', 'member'];
const isISO = (v) => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v) && !isNaN(new Date(v + 'T12:00:00Z').getTime());
// Checks a record from a phone. Returns the record (with wrong kinds of values fixed or left out),
// 'future' for a change stamped too far ahead, or null for a record that cannot be used.
function cleanRecord(r, now) {
  if (!r || typeof r !== 'object' || Array.isArray(r)) return null;
  if (typeof r.id !== 'string' || !/^[a-z0-9]{4,40}$/i.test(r.id)) return null;
  if (typeof r.updated !== 'number' || !isFinite(r.updated) || r.updated < 0) return null;
  if (r.updated > (now || Date.now()) + FUTURE_SLACK) return 'future';
  delete r.sv;
  for (const k of ['at', 'fa', 'doses']) if (r[k] != null && (typeof r[k] !== 'object' || Array.isArray(r[k]))) delete r[k];
  if (r.deleted) return { id: r.id, deleted: true, updated: r.updated };
  for (const k of REC_TEXT) {
    if (r[k] == null || typeof r[k] === 'string') continue;
    if (typeof r[k] === 'number' && isFinite(r[k])) r[k] = String(r[k]); else delete r[k];
  }
  if (r.litter != null && !/^[a-z0-9]{0,40}$/i.test(typeof r.litter === 'string' ? r.litter : '!')) delete r.litter;
  if (r.amount != null && !(typeof r.amount === 'number' && isFinite(r.amount))) { const n = typeof r.amount === 'string' ? Number(r.amount) : NaN; if (r.amount !== '' && isFinite(n)) r.amount = n; else delete r.amount; }
  for (const k of REC_DATES) if (r[k] != null && r[k] !== '' && !isISO(r[k])) r[k] = '';
  const plain = !r.kind || r.kind === 'breeding' || r.kind === 'heat';
  if (plain && !isISO(r.date)) return null;
  if (plain && !r.arch && !r.sow) return null;
  if (JSON.stringify(r).length > MAX_RECORD_BYTES) return null;
  return r;
}
// The same rule as the phones: the newer stamp wins; for equal stamps the record whose contents sort later wins.
function canon(v) {
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).filter((k) => v[k] !== undefined && k !== 'sv').sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
  return JSON.stringify(v === undefined ? null : v);
}
function isNewer(a, b) {
  const sa = a.updated || 0, sb = b.updated || 0;
  if (sa !== sb) return sa > sb;
  return canon(a) > canon(b);
}
// Two people can change different parts of one record before their phones hear about each other: one marks Iron
// done, the other marks Myco. The newer copy wins as a whole, except these parts, which each keep their own time
// (r.at) and are put together, so both people's work counts. This is the same text in index.html and notify/src/index.js.
var PARTS = {
  litter: { wean: ['weaned', 'weanedCount'] },                                   // and each shot in done, as 'd:<shot>'
  svacc: { sched: ['date', 'anchor', 'givenFor', 'done', 'mode', 'days', 'repeat'] },   // and each dose given
  job: { done: ['done'] },
  sow: { status: ['status'], breed: ['breed'], born: ['born'], notes: ['notes'] }
};
function partAt(r, part) {
  var t = r.at && typeof r.at === 'object' && Object.prototype.hasOwnProperty.call(r.at, part) ? r.at[part] : 0;
  return typeof t === 'number' && t > 0 ? Math.min(t, r.updated || 0) : 0;
}
// Every dose given: the ones with their own id, and plain dates from before doses had ids (or an old app version)
function dosesOf(r) {
  var ids = r.doses && typeof r.doses === 'object' && !Array.isArray(r.doses) ? r.doses : {}, left = Object.create(null), known = [], plain = Object.create(null);
  (Array.isArray(r.given) ? r.given : []).forEach(function (d) { left[d] = (left[d] || 0) + 1; });
  Object.keys(ids).forEach(function (id) { if (typeof ids[id] !== 'string') return; known.push([ids[id], id]); if (left[ids[id]]) left[ids[id]]--; });
  Object.keys(left).forEach(function (d) { if (left[d]) plain[d] = left[d]; });
  return { known: known, plain: plain };
}
// A litter's own boxes: when each was last changed is kept in r.fa, so one person's pig counts and another's note
// both stay. fa.t is the time of the change that wrote it. App versions before 59 leave it as it was, so when it is not
// the record's own time, an older version changed the litter last: then the newer copy wins as a whole, as before.
var LITTER_BOXES = ['num', 'sire', 'dam', 'date', 'males', 'females', 'notes', 'arch'];
function boxAt(r, f) { var t = r.fa && typeof r.fa === 'object' ? r.fa[f] : 0; return typeof t === 'number' && t > 0 ? Math.min(t, r.updated || 0) : 0; }
function boxesKept(r) { return !!r.fa && typeof r.fa === 'object' && r.fa.t === r.updated; }
function mergeBoxes(out, base, other) {
  if (!boxesKept(base) || !boxesKept(other)) return;
  var fa = { t: base.updated };
  LITTER_BOXES.forEach(function (f) {
    var tb = boxAt(base, f), to = boxAt(other, f);
    if (to > tb) { if (other[f] === undefined) delete out[f]; else out[f] = other[f]; }
    if (Math.max(tb, to)) fa[f] = Math.max(tb, to);
  });
  out.fa = fa;
}
function mergeRec(a, b) {
  var first = isNewer(a, b), base = first ? a : b, other = first ? b : a, parts = PARTS[base.kind];
  if (base.deleted || other.deleted || base.kind !== other.kind || !parts) return base;
  var out = Object.assign({}, base), at = {};
  function stamp(part) { var t = Math.max(partAt(base, part), partAt(other, part)); if (t) at[part] = t; }
  Object.keys(parts).forEach(function (part) {
    if (partAt(other, part) > partAt(base, part)) parts[part].forEach(function (f) { if (other[f] === undefined) delete out[f]; else out[f] = other[f]; });
    stamp(part);
  });
  if (base.kind === 'litter') {
    var mine = base.done && typeof base.done === 'object' ? base.done : {}, theirs = other.done && typeof other.done === 'object' ? other.done : {}, done = {}, keys = Object.create(null);
    Object.keys(mine).concat(Object.keys(theirs)).forEach(function (k) { keys[k] = true; });
    Object.keys(keys).sort().forEach(function (k) {
      var tb = partAt(base, 'd:' + k), to = partAt(other, 'd:' + k), v = to > tb || (to === tb && mine[k] === undefined) ? theirs[k] : mine[k];
      if (v !== undefined) done[k] = v;
      stamp('d:' + k);
    });
    if (base.done || other.done) out.done = done;
    mergeBoxes(out, base, other);
  }
  if (base.kind === 'svacc') {
    var x = dosesOf(base), y = dosesOf(other), ids = Object.create(null), all = [], days = Object.create(null);
    x.known.concat(y.known).forEach(function (d) { ids[d[1]] = d[0]; });
    Object.keys(ids).forEach(function (id) { all.push([ids[id], id]); });
    Object.keys(x.plain).concat(Object.keys(y.plain)).forEach(function (d) { days[d] = Math.max(x.plain[d] || 0, y.plain[d] || 0); });
    Object.keys(days).forEach(function (d) { for (var i = 0; i < days[d]; i++) all.push([d, '']); });
    all = all.sort(function (p, q) { return p[0] < q[0] ? -1 : p[0] > q[0] ? 1 : p[1] < q[1] ? -1 : p[1] > q[1] ? 1 : 0; }).slice(-40);   // the last 40 doses
    var doses = {};
    all.forEach(function (d) { if (d[1]) doses[d[1]] = d[0]; });
    if (base.given || other.given) out.given = all.map(function (d) { return d[0]; });
    if (Object.keys(doses).length) out.doses = doses; else delete out.doses;
  }
  if (Object.keys(at).length) out.at = at; else delete out.at;
  if (canon(out) === canon(base)) return base;
  out.updated = (base.updated || 0) + 1;             // newer than both, so every phone takes it
  return out;
}
const pad15 = (n) => String(n).padStart(15, '0');
// A record as the phones see it (without the service's own change number)
function pub(r) { if (!r || r.sv === undefined) return r; const { sv, ...rest } = r; return rest; }
// Random codes from letters and numbers that are easy to read aloud (no 0/O, 1/I).
const CODE_ABC = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function randomCode(n) {
  const bytes = crypto.getRandomValues(new Uint8Array(n));
  let out = '';
  for (let i = 0; i < n; i++) out += CODE_ABC[bytes[i] % 32];
  return out;
}
function randomToken() { return b64url(crypto.getRandomValues(new Uint8Array(32))); }
function cleanName(v, max) { return (typeof v === 'string' ? v : '').replace(/\s+/g, ' ').trim().slice(0, max); }
// The Farm plan, bought in the iPhone app through the App Store
const BUNDLE_ID = 'com.sowtracker.app';
const PLAN_PRODUCTS = ['com.sowtracker.app.farm.monthly', 'com.sowtracker.app.farm.yearly'];
const PLAN_GRACE = 3 * 86400000;   // a few days past the end date, while Apple retries a failed renewal
// A farm's plan right now: founder (set by hand), farm (paid and not run out), or free
function planOf(meta) {
  if (meta.plan === 'founder') return 'founder';
  if (meta.planUntil && Date.now() < Math.max(meta.planUntil + PLAN_GRACE, meta.planGrace || 0)) return 'farm';
  if (meta.plan === 'farm' && !meta.planProduct) return 'farm';     // set by hand
  return 'free';
}
// A farm's payments, for the lookups that say which farm they count for
const payList = (meta) => Object.entries(meta.pays || {}).map(([k, p]) => ({ otid: p.otid, tok: p.tok, tid: k.split('|')[1] }));
// Which farm a payment belongs to: where the payer moved it, else the farm it was bought for (the purchase
// carries a code made from the farm's id), else the farm that first showed this subscription.
async function payFarm(store, tx) {
  const otid = String(tx.originalTransactionId || ''), tok = String(tx.appAccountToken || '').toLowerCase();
  const moved = await store.getIndex('mv:' + otid + '|' + tok);
  if (moved) return moved;
  const at = tok ? await store.getIndex('tok:' + tok) : null;
  if (at) return at === 'gone' ? null : at;
  const sub = await store.getIndex('sub:' + otid);
  return sub && (!tok || tok === await farmAccountToken(sub)) ? sub : null;
}
// A deleted farm lets go of its subscriptions, so the payer can use theirs on the next farm
async function freePays(store, farmId, pays) {
  await store.setIndex('tok:' + await farmAccountToken(farmId), 'gone');
  for (const p of pays || []) {
    if ((await store.getIndex('sub:' + p.otid)) === farmId) await store.delIndex('sub:' + p.otid);
    if ((await store.getIndex('mv:' + p.otid + '|' + p.tok)) === farmId) await store.delIndex('mv:' + p.otid + '|' + p.tok);
  }
}
// Free plan: 1 phone and 3 sows. The limits only apply when the LIMITS setting is "on" (App Store version).
const FREE_PHONES = 1;
const MAX_PEOPLE = 50;           // on one farm, so a leaked invite code cannot add people without end
const BACKUP_DAYS = 30;     // daily farm backups kept
const BACKUP_PART = 50;     // records per stored piece
const HOLD_MS = 30 * 86400000;   // a deleted farm is locked and kept this long, so the owner can undo it; then it is erased
const VAULT_BATCH = 10;     // stored pieces sent to the second copy at a time
const GONE_DAYS = 365;      // a deleted record's marker is kept this long, then cleared out
const CHAT_KEEP = 500;      // farm chat messages kept (oldest drop off)
const PHOTO_KEEP = 200;     // farm chat photos kept (the oldest picture goes, its message stays)
const FREE_SOWS = 3;

// A deleted farm that was brought back: its codes work again, and its payments count again unless the payer
// has moved them to another farm in the meantime.
async function wakeFarm(store, farm, farmId, out) {
  const off = [];
  for (const p of out.pays || []) if (p.tid && await store.getIndex('off:' + p.tid)) off.push(p.tid);
  if (off.length) await farm.markOff(off);
  const mine = await farmAccountToken(farmId);
  await store.setIndex('inv:' + out.invite, farmId);
  await store.setIndex('tok:' + mine, farmId);
  for (const p of out.pays || []) {
    const mv = 'mv:' + p.otid + '|' + p.tok;
    const now = (await store.getIndex(mv)) || (await store.getIndex('sub:' + p.otid));
    if (now && now !== farmId) { await farm.dropApple(p.otid); continue; }
    await store.setIndex('sub:' + p.otid, farmId);
    if (p.tok !== mine) await store.setIndex(mv, farmId);
  }
}

// The second copy of a farm's daily backups, kept in storage of its own. If a farm's own storage is ever
// damaged or lost, its backups can still be read here and the farm can be rebuilt with the recovery code.
export class Vault extends DurableObject {
  // parts: the day's records in pieces, starting at piece number from
  async keep(day, from, parts) {
    for (let i = 0; i < parts.length; i++) await this.ctx.storage.put('bk:' + day + ':' + (from + i), parts[i]);
  }
  // Every piece has arrived: only now does the day count as a backup
  async finish(day, count, parts, farm) {
    let n = 0;
    for (let i = 0; i < parts; i++) { const p = await this.ctx.storage.get('bk:' + day + ':' + i); if (!p) throw new Error('piece missing'); n += p.length; }
    if (n !== count) throw new Error('count is off');
    await this.ctx.storage.put('bkday:' + day, { count, parts });
    await this.ctx.storage.put('farm', farm);
    const days = [...(await this.ctx.storage.list({ prefix: 'bkday:' })).keys()].map((k) => k.slice(6)).sort();
    const old = days.slice(0, Math.max(0, days.length - BACKUP_DAYS)), first = days[old.length];
    for (;;) {                                     // older days, and pieces of a copy that never finished
      const page = await this.ctx.storage.list({ prefix: 'bk:', end: 'bk:' + first, limit: 20 });
      if (!page.size) break;
      await this.ctx.storage.delete([...page.keys()]);
    }
    for (const d of old) await this.ctx.storage.delete('bkday:' + d);
  }
  async days() { return [...(await this.ctx.storage.list({ prefix: 'bkday:' })).entries()].map(([k, v]) => ({ date: k.slice(6), count: v.count, parts: v.parts })); }
  async read(day, from, n = VAULT_BATCH) {
    const out = [];
    for (let i = from; i < from + n; i++) { const p = await this.ctx.storage.get('bk:' + day + ':' + i); if (!p) break; out.push(p); }
    return out;
  }
  async farm() { return (await this.ctx.storage.get('farm')) || null; }
  async erase() { await this.ctx.storage.deleteAll(); }
}

// One of these per farm. It holds the farm's records, its members, and who may get in.
// Each phone that joins gets its own secret token; removing a member makes their token useless.
/* ---------- people's own accounts (one object per person who signed in with Apple) ---------- */
// Keeps their name, which farms to look on, and which phones are signed in. Who is on a farm, and as what, is
// always decided by the farm itself: a farm's member carries the account's id (acct).
const SESSIONS_MAX = 10;          // phones signed in per person; the one not used for longest drops off
const ACCOUNT_FARMS_MAX = 40;
const MEMBER_PHONES = 5;          // phones one person can have on a farm
const PHONE_FARMS = 20;           // farms one phone can send at a time
export class Account extends DurableObject {
  async read() { return this.ctx.storage.get('acct'); }
  async signIn(name) {
    const had = await this.read(), a = had || { created: Date.now(), name: '', farms: [], sessions: [] };
    if (!a.name) a.name = cleanName(name, 40);
    const token = randomToken();
    a.sessions.push({ h: await hash('ses:' + token), seen: Date.now() });
    a.sessions = a.sessions.sort((x, y) => y.seen - x.seen).slice(0, SESSIONS_MAX);
    await this.ctx.storage.put('acct', a);
    return { token, name: a.name, email: a.email || '', isNew: !had };
  }
  async open(token) {
    const a = await this.read(), h = await hash('ses:' + token), s = a && a.sessions.find((x) => x.h === h);
    if (!s) return null;
    if (Date.now() - s.seen > 3600000) { s.seen = Date.now(); await this.ctx.storage.put('acct', a); }
    return { name: a.name, farms: a.farms };
  }
  async change(add, drop) {
    const a = await this.read();
    if (!a) return;
    const farms = a.farms.filter((f) => !drop.includes(f));
    add.forEach((f) => { if (!farms.includes(f)) farms.push(f); });
    if (farms.length === a.farms.length && farms.every((f, i) => f === a.farms[i])) return;
    a.farms = farms.slice(-ACCOUNT_FARMS_MAX);
    await this.ctx.storage.put('acct', a);
  }
  async allFarms() { const a = await this.read(); return a ? a.farms : []; }
  // Signs out one phone, or every phone but that one, or all of them
  async signOut(token, others, all) {
    const h = await hash('ses:' + token), a = await this.read();
    if (!a) return;
    a.sessions = all ? [] : a.sessions.filter((x) => (x.h === h) === !!others);
    await this.ctx.storage.put('acct', a);
  }
  async wipe() { await this.ctx.storage.deleteAll(); }
  // What the account page shows, and which logins to erase with the account
  async about() { const a = await this.read(); return a ? { name: a.name, farms: a.farms, email: a.email || '', apple: !!a.apple || !a.email, logins: a.logins || [] } : null; }   // no email: made with Apple
  async addLogin(key, email) {
    const a = await this.read();
    if (!a) return;
    a.logins = (a.logins || []).filter((k) => k !== key).concat(key);
    if (email) a.email = email; else a.apple = true;
    await this.ctx.storage.put('acct', a);
  }

  // The address was shown to be theirs (a code sent to it was typed in). Before that anyone could have made this account
  // with it, so Apple sign-ins added meanwhile are let go. Returns those.
  async proveEmail(mailKey) {
    const a = await this.read();
    if (!a || a.proven) return [];
    const drop = (a.logins || []).filter((k) => k !== mailKey);
    a.logins = (a.logins || []).filter((k) => k === mailKey); a.apple = false; a.proven = true;
    await this.ctx.storage.put('acct', a);
    return drop;
  }

  /* A login is an object of its own, named after the email address or the Apple ID, that points at an account.
     Only a one-way hash of the password is kept. */
  async login() { return this.ctx.storage.get('login'); }
  async loginTo() { const l = await this.login(); return l ? l.to : ''; }
  async loginPoint(to) { await this.ctx.storage.put('login', { to }); }
  async loginMake(to, password) {
    if (await this.login()) return false;
    const salt = randomToken(), pw = await keyHash(password, salt);
    if (await this.login()) return false;                 // someone else took it while this one was being hashed
    await this.ctx.storage.put('login', { to, salt, pw });
    return true;
  }
  // 10 wrong passwords from one place make that place wait 15 minutes, so a stranger who only knows the email cannot
  // keep its owner out. 60 from everywhere together lock the login itself for 15 minutes.
  // A try is counted before the slow part, so many at once do not slip by.
  async loginCheck(password, from = '') {
    const l = await this.login(), t = Date.now(), REST = 15 * 60000;
    if (!l || !l.pw) { await keyHash(password, 'nobody'); return { error: 'wrong' }; }
    if (l.wait && t < l.wait) return { error: 'wait' };
    const bad = {};
    for (const [k, v] of Object.entries(l.bad || {})) if (t - v.at < REST) bad[k] = v;
    if ((bad[from] || { n: 0 }).n >= 10) return { error: 'wait' };
    bad[from] = { n: (bad[from] ? bad[from].n : 0) + 1, at: t };
    l.bad = bad; delete l.wait; delete l.fails;
    if (Object.values(bad).reduce((n, v) => n + v.n, 0) >= 60) l.wait = t + REST;
    await this.ctx.storage.put('login', l);
    if (!sameText(await keyHash(password, l.salt), l.pw)) return { error: 'wrong' };
    const now = await this.login();
    if (!now || now.pw !== l.pw) return { error: 'wrong' };
    if (now.bad) delete now.bad[from];
    await this.ctx.storage.put('login', now);
    return { to: now.to };
  }
  async loginSet(password) {
    const salt = randomToken(), pw = await keyHash(password, salt), l = await this.login();
    if (l) await this.ctx.storage.put('login', { to: l.to, salt, pw, sent: l.sent || [] });
  }
  // A link to set a new password: good for one hour and one use, at most 3 an hour
  async resetStart(email) {
    const code = randomToken(), h = await hash('rst:' + code), l = await this.login();
    if (!l || !l.pw) return '';
    const sent = (l.sent || []).filter((t) => Date.now() - t < 3600000);
    if (sent.length >= 3) return '';
    l.sent = sent.concat(Date.now()); l.reset = { h, until: Date.now() + 3600000, email };
    await this.ctx.storage.put('login', l);
    return code;
  }
  // The email a link is for, while the link still works (the page needs it to work out the password's fingerprint)
  async resetFor(code) {
    const h = await hash('rst:' + code), l = await this.login(), r = l && l.reset;
    return r && r.email && Date.now() < r.until && sameText(r.h, h) ? r.email : '';
  }
  async resetUse(code, password) {
    const h = await hash('rst:' + code), l = await this.login(), r = l && l.reset;
    if (!r || Date.now() > r.until || !sameText(r.h, h)) return { error: 'bad link' };
    delete l.reset;
    await this.ctx.storage.put('login', l);
    await this.loginSet(password);
    return { to: l.to, email: r.email };
  }
  // A login made from a fingerprint worked out earlier (a changed email address, once it is confirmed)
  async loginPut(to, salt, pw) {
    const l = await this.login();
    if (l) return l.to === to;
    await this.ctx.storage.put('login', { to, salt, pw });
    return true;
  }

  // Changing the email: the new address waits here until the link sent to it is tapped, so a typing mistake locks nobody out
  async mailAsk(email, key, password) {
    const code = randomToken(), h = await hash('chg:' + code), salt = randomToken(), pw = await keyHash(password, salt), a = await this.read();
    if (!a) return '';
    const sent = (a.mailSent || []).filter((t) => Date.now() - t < 3600000);
    if (sent.length >= 3) return '';
    a.mailSent = sent.concat(Date.now()); a.mailNew = { email, key, h, salt, pw, until: Date.now() + 3600000 };
    await this.ctx.storage.put('acct', a);
    return code;
  }
  async mailWaiting(code) {
    const h = await hash('chg:' + code), a = await this.read(), m = a && a.mailNew;
    return m && Date.now() < m.until && sameText(m.h, h) ? { email: m.email, key: m.key, salt: m.salt, pw: m.pw, old: a.email } : null;
  }
  async mailDone(code, oldKey) {
    const h = await hash('chg:' + code), a = await this.read(), m = a && a.mailNew;
    if (!m || !sameText(m.h, h)) return false;
    a.email = m.email; a.proven = true; delete a.mailNew;
    a.logins = (a.logins || []).filter((k) => k !== oldKey && k !== m.key).concat(m.key);
    await this.ctx.storage.put('acct', a);
    return true;
  }
  // The password was changed meanwhile: a waiting email change would bring the old one back
  async mailDrop() { const a = await this.read(); if (a && a.mailNew) { delete a.mailNew; await this.ctx.storage.put('acct', a); } }
}
// The phone does the slow part (600,000 rounds, see stretch in index.html) and sends the result, never the password.
// It is hashed once more here, so what is stored cannot be used to sign in.
const goodKey = (v) => /^[0-9a-f]{64}$/.test(String(v || ''));
const keyHash = (k, salt) => hash('pw:' + salt + ':' + k);
function sameText(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
function cleanEmail(v) { const e = String(v || '').trim().toLowerCase(); return e.length <= 120 && /^[^\s@<>",;:]+@[^\s@<>",;:]+\.[^\s@<>",;:]{2,}$/.test(e) ? e : ''; }
// Email goes out through Resend once the secrets MAIL_KEY and MAIL_FROM are set
const canMail = (env) => !!(env.MAIL_KEY && env.MAIL_FROM);
async function sendMail(env, to, subject, text, button, photo) {
  const esc = (t) => String(t).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
  const body = { from: env.MAIL_FROM, to: [to], subject, text: button ? text[0] + '\n\n' + button[1] + '\n\n' + text[1] : text };
  if (button) body.html = '<div style="font:18px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:#0b0b0c;max-width:480px"><p>' + esc(text[0]) + '</p><p><a href="' + esc(button[1])
    + '" style="display:inline-block;background:#ff8a2b;color:#0b0b0c;font-weight:700;text-decoration:none;padding:14px 24px;border-radius:14px">' + esc(button[0]) + '</a></p><p style="color:#5a5a60;font-size:15px">' + esc(text[1]) + '</p></div>';
  if (photo) body.attachments = [{ filename: 'photo.jpg', content: photo.slice(photo.indexOf(',') + 1) }];
  const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + env.MAIL_KEY, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  if (!r.ok) console.log('email failed', r.status);
  return r.ok;
}
// The page the emailed links open. What follows # stays on the phone: browsers do not send it to the website.
const LINK_PAGE = CONTACT + 'reset.html#';
const linkParts = (v) => { const m = /^([\w-]{32})\.([\w-]{43})$/.exec(String(v || '')); return m ? [m[1], m[2]] : null; };

// A chat photo: a JPEG the phone has already shrunk, as a data: address
const goodPhoto = (v) => typeof v === 'string' && v.length <= MAX_PHOTO_CHARS && /^data:image\/jpeg;base64,\/9j\/[A-Za-z0-9+/]+={0,2}$/.test(v);
const photoParts = (v) => { const out = []; for (let i = 0; i < v.length; i += PHOTO_PART) out.push(v.slice(i, i + PHOTO_PART)); return out; };
const photoSide = (n) => Math.min(4000, Math.max(1, Math.round(Number(n)) || 1));

export class Farm extends DurableObject {
  // A farm in its 30 days after being deleted counts as gone everywhere, except for bringing it back
  async meta() { const m = await this.rawMeta(); return m && m.deletedAt ? undefined : m; }
  async rawMeta() { return this.ctx.storage.get('meta'); }
  vault(farmId) { return this.env.VAULT.get(this.env.VAULT.idFromName('vault:' + farmId)); }
  async schedule(t) { const at = await this.ctx.storage.getAlarm(); if (!at || t < at) await this.ctx.storage.setAlarm(t); }
  // Runs by itself: copies the day's backup to the second place, and erases a deleted farm when its 30 days are up
  async alarm() {
    const meta = await this.rawMeta();
    if (!meta) return;
    if (meta.deletedAt && Date.now() >= meta.eraseAt) return this.eraseNow(meta);
    if (meta.farmId && meta.backupDay && meta.vaultDay !== meta.backupDay) {
      try { await this.copyOut(meta); } catch (e) { console.log('second copy failed', String(e)); await this.schedule(Date.now() + 3600000); }
    }
    if (meta.deletedAt) await this.schedule(meta.eraseAt);
  }
  async copyOut(meta) {
    const day = meta.backupDay, info = await this.ctx.storage.get('bkday:' + day), v = this.vault(meta.farmId);
    if (!info) return;
    for (let i = 0; i < info.parts; i += VAULT_BATCH) {
      const parts = [];
      for (let j = i; j < Math.min(info.parts, i + VAULT_BATCH); j++) parts.push(await this.ctx.storage.get('bk:' + day + ':' + j));
      await v.keep(day, i, parts);
    }
    const { pendingRecovery, usedRecovery, deletedAt, eraseAt, ...keep } = meta;
    const owner = (await this.members()).find((m) => m.role === 'owner');
    keep.ownerAcct = (owner && owner.acct) || '';   // so the owner's sign-in can still bring the farm back from the second copy
    await v.finish(day, info.count, info.parts, { meta: keep, logo: (await this.ctx.storage.get('logo')) || '' });
    const now = await this.rawMeta();              // the farm may have changed while the copy was made
    if (now) { now.vaultDay = day; await this.ctx.storage.put('meta', now); }
  }
  async eraseNow(meta) {
    meta.erasing = true;                           // from here on it cannot be brought back
    await this.ctx.storage.put('meta', meta);
    await this.ctx.storage.setAlarm(Date.now() + 86400000);   // if anything below fails, it is tried again
    if (meta.farmId) await this.vault(meta.farmId).erase();
    const store = this.env.STORE.get(this.env.STORE.idFromName('main'));
    if (meta.recoveryHash) await store.delIndex('rec:' + meta.recoveryHash);
    if (meta.usedRecovery) await store.delIndex('rec:' + meta.usedRecovery.hash);
    if (meta.keepRecovery) await store.delIndex('rec:' + meta.keepRecovery);
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
  }
  // Deleting a farm locks it at once; it is erased 30 days later
  async holdFarm(meta) {
    meta.deletedAt = Date.now(); meta.eraseAt = meta.deletedAt + HOLD_MS;
    await this.ctx.storage.put('meta', meta);
    await this.schedule(meta.eraseAt);
    return { invite: meta.invite, until: meta.eraseAt, pays: payList(meta) };
  }
  canWake(meta) { return !!meta && !!meta.deletedAt && !meta.erasing && Date.now() < meta.eraseAt; }
  async wake(meta) {
    delete meta.deletedAt; delete meta.eraseAt;
    await this.ctx.storage.put('meta', meta);
    return { invite: meta.invite, pays: payList(meta) };
  }
  // The owner changed their mind, on the phone that deleted the farm
  async undelete(token) {
    const meta = await this.rawMeta();
    if (!meta) return { error: 'no farm' };
    const h = await hash('tok:' + token), me = (await this.members()).find((m) => this.holds(m, h));
    if (!me || me.role !== 'owner') return { error: 'owner only' };
    if (!meta.deletedAt) return { memberId: me.id };          // already back (the answer got lost the first time)
    if (!this.canWake(meta)) return { error: 'no farm' };
    return { memberId: me.id, woke: await this.wake(meta) };
  }
  // The farm's own storage is empty but the second copy is there: put it back from the newest copy.
  // Everyone but the owner joins again with the new invite code.
  async rebuild(farmId, recoveryHash) {
    const v = this.vault(farmId), snap = await v.farm();
    if (!snap) return null;
    const day = (await v.days()).sort((a, b) => (a.date < b.date ? 1 : -1))[0];
    if (!day) return null;
    const meta = { ...snap.meta, farmId, recoveryHash, invite: randomCode(8), legacyOpen: false, ver: (snap.meta.ver || 1) + 1000000, live: day.count, total: day.count };
    meta.logFrom = meta.ver;
    delete meta.backupDay; delete meta.vaultDay; delete meta.purgeSv; delete meta.purgedTo;
    for (let i = 0; i < day.parts; i += VAULT_BATCH) {
      const parts = await v.read(day.date, i), puts = {};
      parts.forEach((p) => p.forEach((r) => { puts['r:' + r.id] = r; }));
      await this.putMany(puts);
    }
    if (snap.logo) await this.ctx.storage.put('logo', snap.logo);
    await this.putMembers([]);
    await this.ctx.storage.put('meta', meta);
    return meta;
  }
  async members() { return (await this.ctx.storage.get('members')) || []; }
  async putMembers(list) { await this.ctx.storage.put('members', list); }
  async addMember(list, name, role, device) {
    const token = randomToken();
    const m = { id: randomCode(8), name: cleanName(name, 40) || 'Someone', role, tokenHash: await hash('tok:' + token), joined: Date.now(), lastSeen: Date.now() };
    if (device) m.deviceHash = device;
    list.push(m);
    await this.putMembers(list);
    return { member: m, token };
  }
  // Someone who is signed in can be on the farm from more than one phone. Each phone has its own token:
  // the first is m.tokenHash, the rest are in m.more.
  holds(m, h) { return m.tokenHash === h || (m.more || []).some((x) => x.h === h); }
  phonesOf(m) { return (m.tokenHash ? [{ h: m.tokenHash, at: m.tokenAt || m.lastSeen || m.joined || 0 }] : []).concat(m.more || []); }
  // out: why the phones that are let go are off the farm, so they can say so
  setPhones(m, list, out) {
    const keep = list.sort((a, b) => b.at - a.at).slice(0, MEMBER_PHONES);
    if (out) m.out = (m.out || []).concat(this.phonesOf(m).filter((x) => !keep.some((y) => y.h === x.h)).map((x) => ({ h: x.h, why: out }))).slice(-10);
    m.tokenHash = keep[0] ? keep[0].h : ''; m.tokenAt = keep[0] ? keep[0].at : 0;
    m.more = keep.slice(1);
    if (!m.more.length) delete m.more;
  }
  // The keys one person still has on this farm, for keeping their other phones' alerts in step
  keysOf(m) { return { memberId: m.id, keys: this.phonesOf(m).map((x) => x.h) }; }
  async whyOut(token) {
    const h = await hash('tok:' + token);
    for (const m of await this.members()) { const o = (m.out || []).find((x) => x.h === h); if (o) return o.why; }
    return '';
  }
  // A phone on this farm belongs to someone who signed in: their account can find the farm from now on.
  // When they were on the farm twice (two phones that joined apart), the two become one, keeping the owner's place.
  async claim(token, acct) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    if (me.acct && me.acct !== acct) return { error: 'taken' };
    let list = await this.members();
    const mine = list.find((m) => m.id === me.id), other = list.find((m) => m.acct === acct && m.id !== me.id);
    let keep = mine, gone = '';
    if (other) {
      const drop = mine.role === 'owner' ? other : mine;
      keep = drop === mine ? other : mine; gone = drop.id;
      this.setPhones(keep, this.phonesOf(keep).concat(this.phonesOf(drop)));
      list = list.filter((m) => m !== drop);
      await this.ctx.storage.delete('rem:' + gone);
    }
    if (other || keep.acct !== acct) { keep.acct = acct; await this.putMembers(list); }
    return { memberId: keep.id, role: keep.role, name: (await this.meta()).name, gone, left: this.keysOf(keep) };
  }
  // Someone joined their two accounts into one
  async moveAcct(from, to) {
    let list = await this.members();
    const a = list.find((m) => m.acct === from), b = list.find((m) => m.acct === to);
    if (!a) return { gone: '' };
    if (!b) { a.acct = to; await this.putMembers(list); return { gone: '' }; }
    const keep = a.role === 'owner' ? a : b, drop = keep === a ? b : a;
    this.setPhones(keep, this.phonesOf(keep).concat(this.phonesOf(drop)));
    keep.acct = to;
    await this.putMembers(list.filter((m) => m !== drop));
    await this.ctx.storage.delete('rem:' + drop.id);
    return { gone: drop.id };
  }
  // A phone someone just signed in on: gives it a token of its own for this farm
  async openFor(acct, farmId, name, enforce, quiet) {
    let meta = await this.rawMeta(), woke = null;
    if (!meta) {
      // The farm's own storage is lost: its owner's sign-in brings it back from the second copy
      const snap = await this.vault(farmId).farm();
      if (!snap || !snap.meta || !snap.meta.ownerAcct || snap.meta.ownerAcct !== acct) return { error: 'no farm' };
      meta = await this.rebuild(farmId, snap.meta.recoveryHash);
      if (!meta) return { error: 'no farm' };
      const { member } = await this.addMember([], name, 'owner');
      const l = await this.members(); l.find((m) => m.id === member.id).acct = acct; await this.putMembers(l);
      woke = { invite: meta.invite, pays: payList(meta) };
    }
    const list = await this.members(), m = list.find((x) => x.acct === acct);
    if (!m) return { error: 'not member' };
    if (meta.deletedAt && (m.role !== 'owner' || !this.canWake(meta))) return { error: 'closed' };
    // quiet: the phone only checked in by itself, so a free farm that is open on another phone stays there
    if (quiet && !woke && enforce && planOf(meta) === 'free' && !meta.deletedAt && this.phonesOf(m).length) return { error: 'elsewhere', name: meta.name };
    const token = randomToken(), it = { h: await hash('tok:' + token), at: Date.now() };
    // The free plan covers one phone: the newest one
    if (enforce && planOf(meta) === 'free' && !meta.deletedAt) this.setPhones(m, [it], 'phone');
    else this.setPhones(m, this.phonesOf(m).concat([it]), 'phone');
    m.lastSeen = Date.now();
    await this.putMembers(list);
    return { token, memberId: m.id, role: m.role, name: meta.name, left: this.keysOf(m), ...(meta.deletedAt ? { deleted: true, until: meta.eraseAt } : {}), ...(woke ? { woke } : {}) };
  }
  // Signing out: one phone lets go of the farm (its person stays on it), or every phone of theirs but one
  // An owner who signs out their other phones gets a new invite code too: a lost phone may still show the old one.
  async letGo(acct, token, others) {
    const list = await this.members(), m = list.find((x) => x.acct === acct), h = await hash('tok:' + token);
    if (!m) return null;
    this.setPhones(m, this.phonesOf(m).filter((x) => (x.h === h) === !!others), others ? 'out' : '');
    await this.putMembers(list);
    const out = this.keysOf(m), meta = others && m.role === 'owner' ? await this.meta() : null;
    if (meta) {
      out.oldInvite = meta.invite; meta.invite = randomCode(8); out.invite = meta.invite; meta.legacyOpen = false;
      await this.ctx.storage.put('meta', meta);
    }
    return out;
  }
  async peek(acct) {
    const meta = await this.rawMeta(), m = meta && (await this.members()).find((x) => x.acct === acct);
    return m ? { id: m.id, role: m.role, name: meta.name, deleted: !!meta.deletedAt } : null;
  }
  // An account is being deleted: its person comes off the farm (never the owner of a farm in use; that is checked first)
  // Someone is off the farm: their notification settings (which hold their name) go too
  async dropPrefs(meta, id) {
    const key = 'pf' + String(id).toLowerCase(), had = await this.ctx.storage.get('r:' + key);
    if (!meta || !had || had.deleted) return;
    await this.readyMeta(meta);
    await this.takeRecords(meta, [{ id: key, deleted: true, updated: Math.max(Date.now(), (had.updated || 0) + 1) }], false, 0);
  }
  async forget(acct) {
    const meta = await this.rawMeta(), list = await this.members(), m = list.find((x) => x.acct === acct);
    if (!m) return {};
    if (meta && meta.deletedAt) { delete m.acct; await this.putMembers(list); return {}; }
    if (m.role === 'owner') return { error: 'owner' };
    await this.putMembers(list.filter((x) => x !== m));
    await this.ctx.storage.delete('rem:' + m.id);
    await this.dropPrefs(await this.meta(), m.id);
    return { gone: m.id };
  }
  async auth(token) {
    if (typeof token !== 'string' || token.length < 20) return null;
    if (!(await this.meta())) return null;         // deleted
    const h = await hash('tok:' + token);
    const list = await this.members();
    const m = list.find((x) => this.holds(x, h));
    if (!m) return null;
    const more = (m.more || []).find((x) => x.h === h), at = more ? more.at : m.tokenAt || (m.more ? 0 : m.lastSeen) || 0;
    if (Date.now() - Math.min(m.lastSeen || 0, at) > 3600000) { m.lastSeen = Date.now(); if (more) more.at = Date.now(); else m.tokenAt = Date.now(); await this.putMembers(list); }
    return m;
  }
  // A Farm plan purchase, renewal or refund from the App Store (already checked as signed by Apple).
  // Every payment is kept on its own line, so a notice about an old payment or another subscription never
  // switches off a plan that is paid up. For one payment, the newest record from Apple wins.
  // renewal: Apple's renewal details, when they came along (will it renew, extra days while a payment is retried).
  async applyApple(tx, renewal) {
    const meta = await this.meta();
    if (!meta) return { error: 'no farm' };
    const signed = Number(tx.signedDate) || 0, otid = String(tx.originalTransactionId || '');
    const pays = meta.pays || {}, k = otid + '|' + String(tx.transactionId || '');
    if (!pays[k] || signed >= pays[k].signed) {
      pays[k] = { otid, tok: String(tx.appAccountToken || '').toLowerCase(), until: Number(tx.expiresDate) || 0, off: !!tx.revocationDate, product: String(tx.productId || ''), env: String(tx.environment || ''), signed };
    }
    if (renewal && String(renewal.originalTransactionId || otid) === otid && (Number(renewal.signedDate) || 0) >= (meta.renewSigned || 0)) {
      meta.renewSigned = Number(renewal.signedDate) || 0;
      meta.planGrace = Number(renewal.gracePeriodExpiresDate) || 0;
      if (renewal.autoRenewStatus !== undefined) meta.planRenews = Number(renewal.autoRenewStatus) === 1;
      if (PLAN_PRODUCTS.includes(renewal.autoRenewProductId)) meta.planNext = renewal.autoRenewProductId;   // the plan it renews as
    }
    this.countPays(meta, pays);
    await this.ctx.storage.put('meta', meta);
    return { plan: planOf(meta), planUntil: meta.planUntil || 0, planProduct: meta.planProduct || '' };
  }
  // The plan runs to the end of the latest payment that was not refunded
  countPays(meta, pays) {
    const keys = Object.keys(pays).sort((a, b) => pays[b].until - pays[a].until);
    keys.slice(60).forEach((x) => { if (pays[x].until < Date.now() - 90 * 86400000) delete pays[x]; });
    const best = keys.map((x) => pays[x]).filter((p) => p && !p.off)[0];
    if (!best) meta.planGrace = 0;
    meta.pays = pays;
    meta.planUntil = best ? best.until : 0;
    meta.planProduct = best ? best.product : '';
    meta.planOtid = best ? best.otid : '';
    meta.planEnv = best ? best.env : '';
  }
  // Refunds that came while the farm was deleted. tids: the payments that were refunded
  async markOff(tids) {
    const meta = await this.meta();
    if (!meta || !meta.pays) return;
    Object.keys(meta.pays).forEach((k) => { if (tids.includes(k.split('|')[1])) meta.pays[k].off = true; });
    this.countPays(meta, meta.pays);
    await this.ctx.storage.put('meta', meta);
  }
  async applePlan(token, tx, ownerOnly) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    if (ownerOnly && me.role !== 'owner') return { error: 'owner only' };
    return tx ? this.applyApple(tx) : { ok: true };
  }
  // The subscription was moved to another farm by the person who pays for it
  async dropApple(otid) {
    const meta = await this.meta();
    if (!meta || !meta.pays) return;
    const pays = meta.pays;
    Object.keys(pays).forEach((x) => { if (pays[x].otid === otid) delete pays[x]; });
    meta.planGrace = 0;
    this.countPays(meta, pays);
    await this.ctx.storage.put('meta', meta);
  }
  // What a member sees about the farm. Only the owner sees the invite code.
  async info(me, enforce) {
    const meta = await this.meta();
    const list = await this.members();
    return {
      farmId: meta.farmId, name: meta.name, plan: planOf(meta), planUntil: meta.planUntil || 0, planProduct: meta.planProduct || '', planRenews: meta.planRenews !== false, planNext: meta.planNext || '', enforce: !!enforce,
      limits: { phones: FREE_PHONES, sows: FREE_SOWS },
      memberId: me.id, role: me.role, signedIn: !!me.acct,
      invite: me.role === 'owner' ? meta.invite : '',
      logoAt: meta.logoAt || 0,
      members: list.map((m) => ({ id: m.id, name: m.name, role: m.role, lastSeen: m.lastSeen, joined: m.joined }))
    };
  }
  async setup(farmId, farmName, ownerName, plan, invite, recoveryHash, rid) {
    if (await this.rawMeta()) return { error: 'exists' };
    await this.ctx.storage.put('meta', { ...(rid ? { rid } : {}), farmId, created: Date.now(), ver: 1, name: cleanName(farmName, 60) || 'My farm', plan, invite, recoveryHash, legacyOpen: false });
    const { member, token } = await this.addMember([], ownerName, 'owner');
    return { token, memberId: member.id };
  }
  // The answer to "make a farm" got lost and the phone asked again: the same farm, with a new key and recovery code,
  // as long as nothing has happened on it yet
  async setupAgain(rid, farmName, ownerName) {
    const meta = await this.meta(), list = await this.members();
    if (!meta || !rid || meta.rid !== rid || list.length !== 1 || list[0].acct || meta.ver !== 1 || Date.now() - meta.created > 86400000) return { error: 'no' };
    meta.name = cleanName(farmName, 60) || meta.name;
    const rec = await this.newRecovery(meta);
    await this.ctx.storage.put('meta', meta);
    const { member, token } = await this.addMember([], ownerName, 'owner');
    return { token, memberId: member.id, invite: meta.invite, ...rec };
  }
  async join(name, enforce, device, invite) {
    const meta = await this.meta();
    if (!meta) return { error: 'no farm' };
    if (invite !== meta.invite) return { error: 'bad invite' };   // an old code left in the lookup never lets anyone in
    let list = await this.members();
    // The same phone joining again (after the app lost its farm details) replaces its old entry instead of adding a second one
    const was = list.length;
    if (device) list = list.filter((m) => !(m.role !== 'owner' && !m.acct && m.deviceHash === device));
    if (list.length === was && enforce && planOf(meta) === 'free' && list.length >= FREE_PHONES) return { error: 'upgrade' };
    if (list.length >= MAX_PEOPLE) return { error: 'people full' };
    if (!list.length) return { error: 'no farm' };   // a farm everyone left is gone; an old invite never makes a new owner
    const { member, token } = await this.addMember(list, name, 'member', device);
    return { token, memberId: member.id };
  }
  // A phone from before farm accounts, holding the old 12-letter share code, moves onto the new system.
  // The first one becomes the owner. The old code works for 14 days after that (so the rest of the crew can move over),
  // and stops sooner once the owner removes someone or makes a new invite.
  async upgrade(farmId, name) {
    const meta = await this.meta();
    if (!meta) return { error: 'no farm' };
    if (meta.legacyOpen === false || (meta.legacyUntil && Date.now() > meta.legacyUntil)) return { error: 'closed' };
    const list = await this.members();
    if (!list.length) {
      meta.farmId = farmId; meta.name = meta.name || 'My farm'; meta.plan = meta.plan || 'founder';
      meta.invite = meta.invite || randomCode(8); meta.legacyOpen = true;
    }
    if (!meta.legacyUntil) meta.legacyUntil = Date.now() + 14 * 86400000;
    await this.ctx.storage.put('meta', meta);
    const { member, token } = await this.addMember(list, name, list.length ? 'member' : 'owner');
    return { token, memberId: member.id, invite: meta.invite };
  }
  // A new recovery code for the farm. Only its fingerprint is kept; the code itself is shown once.
  async newRecovery(meta) {
    const code = randomCode(16);
    const old = meta.recoveryHash;
    const made = await hash('rec:' + code), cur = await this.rawMeta();
    // Phones may have synced while the fingerprint was made: keep their counts, or their changes would be numbered twice
    if (cur) for (const k of ['ver', 'live', 'total', 'logFrom', 'backupDay', 'vaultDay', 'purgeSv', 'purgedTo']) if (cur[k] !== undefined) meta[k] = cur[k];
    meta.recoveryHash = made;
    return { recovery: code, oldRecoveryHash: old, recoveryHash: meta.recoveryHash };
  }
  async recover(recoveryHash, name, farmId) {
    const had = await this.rawMeta();
    const meta = had || await this.rebuild(farmId, recoveryHash);
    // The code just used keeps working for a day, until the new owner phone first syncs: if the answer never
    // reached that phone (lost signal), the owner can enter the same code again instead of being locked out.
    const used = meta && meta.usedRecovery;
    const again = !!used && used.hash === recoveryHash && Date.now() < used.until;
    const kept = !!meta && !!meta.keepRecovery && meta.keepRecovery === recoveryHash;       // a newer code was made but never reached the owner
    if (!meta || (meta.recoveryHash !== recoveryHash && !again && !kept)) return { error: 'bad recovery' };
    if (meta.deletedAt && !this.canWake(meta)) return { error: 'bad recovery' };
    const woke = meta.deletedAt ? await this.wake(meta) : had ? null : { invite: meta.invite, pays: payList(meta) };
    // The recovery code is the owner's: the old owner phone is replaced (it is usually the lost phone)
    const all = await this.members(), list = all.filter((m) => m.role !== 'owner'), gone = all.filter((m) => m.role === 'owner').map((m) => m.id);
    const { member, token } = await this.addMember(list, name, 'owner');
    for (const g of gone) await this.ctx.storage.delete('rem:' + g);
    // The lost phone may still show the invite code: make a new one so it cannot just join again
    const oldInvite = meta.invite;
    meta.invite = randomCode(8); meta.legacyOpen = false;
    // A recovery code works once: the new owner phone gets a new one to write down
    const rec = await this.newRecovery(meta);
    delete meta.pendingRecovery;
    const drop = [again || kept ? rec.oldRecoveryHash : '', meta.keepRecovery && !kept ? meta.keepRecovery : ''].filter(Boolean);
    delete meta.keepRecovery;
    meta.usedRecovery = { hash: recoveryHash, until: again ? used.until : Date.now() + 86400000 };
    await this.ctx.storage.put('meta', meta);
    // Only a code nobody ever received is dropped now; the used one goes at the new owner's first sync
    return { token, memberId: member.id, recovery: rec.recovery, recoveryHash: rec.recoveryHash, drop, gone, oldInvite, invite: meta.invite, ...(woke ? { woke: { ...woke, invite: meta.invite } } : {}) };
  }
  // Owner-only changes. Returns what the Worker needs to update its lookups.
  async admin(token, action, target, value) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    if (me.role !== 'owner') return { error: 'owner only' };
    const meta = await this.meta();
    let list = await this.members();
    const out = { ok: true };
    if (action === 'remove') {
      if (target === me.id) return { error: 'use leave' };
      list = list.filter((m) => m.id !== target);
      await this.putMembers(list);
      await this.ctx.storage.delete('rem:' + target);
      await this.dropPrefs(meta, target);
      meta.legacyOpen = false;
      out.removed = [target];
      // The removed person still knows the invite code: make a new one so they cannot just join again
      out.oldInvite = meta.invite;
      meta.invite = randomCode(8);
      out.invite = meta.invite;
    } else if (action === 'makeOwner') {
      const t = list.find((m) => m.id === target);
      if (!t) return { error: 'no member' };
      list.forEach((m) => { m.role = m.id === target ? 'owner' : 'member'; });
      await this.putMembers(list);
      // The old owner's recovery code stops working; the new owner gets their own at their next sync
      const rec = await this.newRecovery(meta);
      if (meta.keepRecovery) { out.dropRecovery = meta.keepRecovery; delete meta.keepRecovery; }
      if (!t.acct) meta.pendingRecovery = { member: target, code: rec.recovery };   // someone signed in does not need a code
      else delete meta.pendingRecovery;
      delete meta.usedRecovery;
      out.oldRecoveryHash = rec.oldRecoveryHash; out.recoveryHash = rec.recoveryHash;
    } else if (action === 'newInvite') {
      out.oldInvite = meta.invite;
      meta.invite = randomCode(8);
      out.invite = meta.invite;
      meta.legacyOpen = false;
    } else if (action === 'newRecovery') {
      const rec = await this.newRecovery(meta);
      delete meta.pendingRecovery; delete meta.usedRecovery;
      out.recovery = rec.recovery; out.recoveryHash = rec.recoveryHash; out.oldRecoveryHash = rec.oldRecoveryHash;
      // The code the owner has written down keeps working until the phone says the new one arrived ('gotRecovery')
      if (value === 'keep') {
        if (!meta.keepRecovery) { meta.keepRecovery = rec.oldRecoveryHash; out.oldRecoveryHash = ''; }      // (else the one in between never arrived: it is dropped)
      } else if (meta.keepRecovery) { out.dropRecovery = meta.keepRecovery; delete meta.keepRecovery; }
    } else if (action === 'gotRecovery') {
      if (meta.keepRecovery) { out.dropRecovery = meta.keepRecovery; delete meta.keepRecovery; }
    } else if (action === 'rename') {
      meta.name = cleanName(value, 60) || meta.name;
    } else if (action === 'delete') {
      return { ok: true, deleted: true, ...(await this.holdFarm(meta)) };
    } else return { error: 'bad action' };
    await this.ctx.storage.put('meta', meta);
    return out;
  }
  // Farm chat. Stored apart from the farm's records, keyed by time so new messages are easy to find.
  async memberIds() { return (await this.members()).map((m) => m.id); }
  // photo: { image, w, h } for a picture; text is then the few words with it (or nothing)
  async chatSend(token, text, clientId, photo) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    // No more than 20 messages in any 60 seconds from one person
    this.chatRate = this.chatRate || {};
    const id = /^[a-z0-9]{4,40}$/i.test(String(clientId || '')) ? String(clientId) : randomCode(12).toLowerCase();
    const already = await this.ctx.storage.get('cid:' + id);
    if (already) return { msg: already };                    // sent twice (no signal the first time): keep one, notify once, and it does not count
    if (photo && !goodPhoto(photo.image)) return { error: 'bad photo' };
    const nowMs = Date.now(), sent = (this.chatRate[me.id] || []).filter((t) => nowMs - t < 60000);
    if (sent.length >= 20) { this.chatRate[me.id] = sent; return { error: 'slow down' }; }
    sent.push(nowMs);
    this.chatRate[me.id] = sent;
    let body = (typeof text === 'string' ? text : '').replace(/\r/g, '').trim().slice(0, 1000);
    if (/[\ud800-\udbff]$/.test(body)) body = body.slice(0, -1);        // never cut an emoji in half
    if (!body && !photo) return { error: 'empty' };
    const clean = starWords(body), starred = clean !== body;             // before it is kept, sent or shown in an alert
    // Each message gets a number higher than every message before it, so a phone asking for
    // "everything after number N" never skips one (two messages in the same millisecond, a clock step back).
    if (this.chatSeq === undefined) {
      const lastMsg = await this.ctx.storage.list({ prefix: 'c:', reverse: true, limit: 1 });
      const lastKey = [...lastMsg.keys()][0];
      this.chatSeq = Math.max(Number((await this.ctx.storage.get('chatSeq')) || 0), lastKey ? Number(lastKey.slice(2, 17)) : 0);
    }
    const seq = Math.max(this.chatSeq + 1, Date.now());
    this.chatSeq = seq;
    await this.ctx.storage.put('chatSeq', seq);
    // Phones on a version from before photos show the words only, so the words say it is a photo
    const msg = { id, at: Date.now(), seq, by: me.name, byId: me.id, text: photo ? (clean ? 'Photo: ' + clean : 'Photo') : clean };
    if (photo) {
      const parts = photoParts(photo.image);
      for (let i = 0; i < parts.length; i++) await this.ctx.storage.put('ph:' + id + ':' + i, parts[i]);
      await this.ctx.storage.put('pl:' + pad15(seq) + ':' + id, parts.length);
      msg.photo = { w: photoSide(photo.w), h: photoSide(photo.h), n: parts.length, cap: clean };
      const pics = [...(await this.ctx.storage.list({ prefix: 'pl:' })).keys()];
      for (const old of pics.slice(0, Math.max(0, pics.length - PHOTO_KEEP))) await this.dropPhoto(old);
    }
    const k = 'c:' + pad15(seq) + ':' + id;
    await this.ctx.storage.put(k, msg);
    await this.ctx.storage.put('cid:' + id, msg);
    const all = await this.ctx.storage.list({ prefix: 'c:' });
    if (all.size > CHAT_KEEP) {
      for (const [old, m] of [...all.entries()].slice(0, all.size - CHAT_KEEP)) {
        await this.ctx.storage.delete(old);
        await this.ctx.storage.delete('cid:' + m.id);
        if (m.photo) await this.dropPhoto('pl:' + pad15(m.seq) + ':' + m.id);
      }
    }
    return { msg, fresh: true, starred };
  }
  // key: pl:<message number>:<message id>, which holds how many pieces the photo is in
  async dropPhoto(key) {
    const n = (await this.ctx.storage.get(key)) || 0, id = key.slice(19);
    for (let i = 0; i < n; i++) await this.ctx.storage.delete('ph:' + id + ':' + i);
    await this.ctx.storage.delete(key);
  }
  async photoData(m) {
    let image = '';
    for (let i = 0; i < m.photo.n; i++) { const p = await this.ctx.storage.get('ph:' + m.id + ':' + i); if (!p) return ''; image += p; }
    return image;
  }
  async photoGet(token, id) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    const m = /^[a-z0-9]{4,40}$/i.test(String(id || '')) ? await this.ctx.storage.get('cid:' + id) : null;
    const image = m && m.photo ? await this.photoData(m) : '';
    return image ? { image } : { error: 'gone' };
  }
  // Someone reported a message: what support needs to know about it
  async chatReport(token, id) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    const m = /^[a-z0-9]{4,40}$/i.test(String(id || '')) ? await this.ctx.storage.get('cid:' + id) : null;
    if (!m) return { error: 'no message' };
    const meta = await this.meta();
    return { photo: m.photo ? await this.photoData(m) : '', report: { farm: meta.name, farmId: meta.farmId || '', by: m.by, byId: m.byId, at: m.at, text: m.text, from: me.name, fromId: me.id } };
  }
  async chatSince(token, since) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    const start = 'c:' + String(Math.max(0, Number(since) || 0) + 1).padStart(15, '0');
    const list = await this.ctx.storage.list({ prefix: 'c:', start });
    return { messages: [...list.entries()].map(([k, m]) => (m.seq ? m : { ...m, seq: Number(k.slice(2, 17)) })) };
  }
  async leave(token) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    let list = await this.members();
    if (me.role === 'owner' && list.length > 1) return { error: 'owner must hand over' };
    list = list.filter((m) => m.id !== me.id);
    if (!list.length) {
      // The last person left: the same as deleting the farm (the recovery code brings it back for 30 days)
      return { ok: true, empty: true, memberId: me.id, ...(await this.holdFarm(await this.meta())) };
    }
    await this.putMembers(list);
    await this.ctx.storage.delete('rem:' + me.id);
    await this.dropPrefs(await this.meta(), me.id);
    return { ok: true, empty: false, memberId: me.id };
  }
  // Every stored record, read a piece at a time (a big farm does not fit in one read).
  async eachRecord(fn) {
    let after = '';
    for (;;) {
      const page = await this.ctx.storage.list(after ? { prefix: 'r:', startAfter: after, limit: 1000 } : { prefix: 'r:', limit: 1000 });
      if (!page.size) return;
      for (const [k, r] of page) { after = k; await fn(r, k); }
      if (page.size < 1000) return;
    }
  }
  // Counts kept in meta so a sync does not have to read every record: live records, all stored records,
  // and where the change log starts (a phone that last synced before that gets everything once).
  async readyMeta(meta) {
    if (meta.live !== undefined && meta.logFrom !== undefined) return;
    let live = 0, total = 0;
    await this.eachRecord((r) => { total++; if (!r.deleted) live++; });
    meta.live = live; meta.total = total; meta.logFrom = meta.ver;
    await this.ctx.storage.put('meta', meta);
  }
  async getMany(keys) {
    const out = new Map();
    for (let i = 0; i < keys.length; i += 128) {
      const got = await this.ctx.storage.get(keys.slice(i, i + 128));
      for (const [k, v] of got) out.set(k, v);
    }
    return out;
  }
  async putMany(obj) {
    const keys = Object.keys(obj);
    for (let i = 0; i < keys.length; i += 128) {
      const batch = {};
      keys.slice(i, i + 128).forEach((k) => { batch[k] = obj[k]; });
      await this.ctx.storage.put(batch);
    }
  }
  async delMany(keys) {
    for (let i = 0; i < keys.length; i += 128) await this.ctx.storage.delete(keys.slice(i, i + 128));
  }
  // Takes records from a phone. Each change gets the farm's next change number, kept in a log
  // ('x:<number>:<id>') so phones can ask for just what changed since they last synced.
  async takeRecords(meta, records, enforce, ver0) {
    const now = Date.now();
    const refused = { future: 0, bad: 0, full: 0, limited: 0, old: 0 };
    const newJobs = [], heldIds = [];     // heldIds: records not taken (free plan limit, farm full); the phone keeps and re-sends them
    const byId = new Map();
    for (const raw of records || []) {
      const r = cleanRecord(raw, now);
      if (r === 'future') { refused.future++; continue; }
      if (!r) { refused.bad++; continue; }
      const prev = byId.get(r.id);
      byId.set(r.id, prev ? mergeRec(prev, r) : r);
    }
    if (!byId.size) return { taken: 0, refused, newJobs };
    const have = await this.getMany([...byId.keys()].map((id) => 'r:' + id));
    for (const [id, r] of byId) { const old = have.get('r:' + id); if (old) byId.set(id, mergeRec(pub(old), r)); }     // both people's shots count
    // Free plan (when limits are on): records for more than 3 sows are not taken
    const limitSows = enforce && planOf(meta) === 'free';
    const fits = limitSows ? await this.sowRoom([...byId.values()].filter((r) => { const old = have.get('r:' + r.id); return !old || isNewer(r, old); })) : null;
    const ver = meta.ver + 1, puts = {}, dels = [];
    const stale = !!meta.purgeSv && ver0 > 0 && ver0 < meta.purgeSv;
    let taken = 0;
    for (const r of byId.values()) {
      const k = 'r:' + r.id, old = have.get(k);
      if (old && !isNewer(r, old)) continue;
      // A phone that has not synced since before old delete markers were cleared out may still hold
      // records deleted long ago: an old record the farm does not have is not taken back from it.
      if (!old && stale && (r.updated || 0) < meta.purgedTo) { refused.old++; continue; }
      if (fits && !fits(r)) { refused.limited++; heldIds.push(r.id); continue; }
      const liveUp = (r.deleted ? 0 : 1) - (old && !old.deleted ? 1 : 0);
      if (!old && meta.total >= MAX_STORED) { refused.full++; heldIds.push(r.id); continue; }
      if (liveUp > 0 && meta.live >= MAX_LIVE) { refused.full++; heldIds.push(r.id); continue; }
      meta.live += liveUp;
      if (!old) meta.total++;
      // A job nobody has seen before, added in the last 3 days (not an old one from a phone that just joined)
      if (!old && r.kind === 'job' && !r.deleted && typeof r.text === 'string' && now - (Number(r.created) || 0) < 3 * 86400000) {
        newJobs.push({ text: cutAt(r.text, 200), by: cutAt(r.by, 40), due: String(r.due || '').slice(0, 10), who: cutAt(r.who, 40) });
      }
      if (old && old.sv !== undefined) dels.push('x:' + pad15(old.sv) + ':' + r.id);
      r.sv = ver;
      puts[k] = r;
      puts['x:' + pad15(ver) + ':' + r.id] = 1;
      taken++;
    }
    if (taken) {
      await this.putMany(puts);
      await this.delMany(dels);
      meta.ver = ver;
    }
    await this.ctx.storage.put('meta', meta);
    return { taken, refused, newJobs, heldIds };
  }
  // Free plan: which of these changes fit in 3 sows. Counted the way the app counts them: sows still in the
  // herd, after the whole batch, so selling, deleting or renaming a sow makes room for the next one.
  async sowRoom(changes) {
    const norm = (n) => String(n || '').toLowerCase().replace(/\s+/g, ' ').trim();
    const line = (r) => {
      const n = r.deleted ? '' : norm(r.kind === 'sow' ? r.name : !r.kind || r.kind === 'svacc' || (r.kind === 'sale' && !r.litter) ? r.sow : '');      // a litter's money goes by the litter
      return n ? { n, herd: r.kind !== 'sow' ? '' : r.status && r.status !== 'in' ? 'gone' : 'in' } : null;
    };
    const count = (m) => {
      const all = new Set(), here = new Set(), gone = new Set();
      for (const v of m.values()) { all.add(v.n); if (v.herd === 'in') here.add(v.n); else if (v.herd === 'gone') gone.add(v.n); }
      for (const n of gone) if (!here.has(n)) all.delete(n); else gone.delete(n);
      return { all, gone };
    };
    const now = new Map();
    const gone0 = new Set();
    await this.eachRecord((r) => { const v = line(r); if (v) now.set(r.id, v); else if (r.deleted) gone0.add(r.id); });
    // A record the farm had before (Undo, a backup) may always come back
    changes.forEach((r) => { if (gone0.has(r.id)) { const v = line(r); if (v) now.set(r.id, v); } });
    const before = count(now).all.size, ok = new Set();
    const put = (m, r) => { const v = line(r); if (v) m.set(r.id, v); else m.delete(r.id); };
    // First what makes room or adds no sow: deletes, sows that left, records the farm already has
    const tryAll = new Map(now), first = changes.filter((r) => { const v = line(r); return !v || v.herd === 'gone' || now.has(r.id); });
    first.forEach((r) => put(tryAll, r));
    let base = tryAll, taken = first;
    if (count(tryAll).all.size > Math.max(FREE_SOWS, before)) {
      base = new Map(now);
      taken = first.filter((r) => { const v = line(r); return !v || v.herd === 'gone' || v.n === now.get(r.id).n; });
      taken.forEach((r) => put(base, r));
    }
    taken.forEach((r) => ok.add(r.id));
    const { all, gone } = count(base);
    for (const r of changes) {
      if (ok.has(r.id)) continue;
      const v = line(r);
      if (!all.has(v.n) && !(gone.has(v.n) && v.herd !== 'in')) {
        if (all.size >= FREE_SOWS) continue;
        all.add(v.n);
      }
      ok.add(r.id);
    }
    return (r) => ok.has(r.id);
  }
  // What a phone is missing, one page at a time. cursor: where the last page stopped
  // ('X|<log key>' for changes since ver, 'F|<ver>|<record key>' for everything).
  async pageOut(meta, ver, cursor) {
    const out = [];
    let bytes = 0, more = false, last = '';
    const fits = (r) => { const n = JSON.stringify(r).length; if (out.length && (out.length >= PAGE_RECORDS || bytes + n > PAGE_BYTES)) return false; bytes += n; out.push(pub(r)); return true; };
    const stale = !!meta.purgeSv && ver > 0 && ver < meta.purgeSv;
    const full = cursor.startsWith('F|') || (!cursor.startsWith('X|') && (ver < meta.logFrom || ver > meta.ver || stale));
    if (full) {
      const parts = cursor.startsWith('F|') ? cursor.split('|') : ['F', String(meta.ver), ''];
      const target = Number(parts[1]) || 0;
      let after = parts.slice(2).join('|');
      outer: for (;;) {
        const page = await this.ctx.storage.list(after ? { prefix: 'r:', startAfter: after, limit: 500 } : { prefix: 'r:', limit: 500 });
        for (const [k, r] of page) {
          if (!fits(r)) { more = true; break outer; }
          after = k;
        }
        if (page.size < 500) break;
      }
      if (more) return { records: out, more: true, cursor: 'F|' + target + '|' + after, ver };
      return stale ? { records: out, more: false, ver: target, dropOld: meta.purgedTo } : { records: out, more: false, ver: target };
    }
    let start = cursor.startsWith('X|') ? cursor.slice(2) : '';
    for (;;) {
      const page = await this.ctx.storage.list(start ? { prefix: 'x:', startAfter: start, limit: 500 } : { prefix: 'x:', start: 'x:' + pad15(ver + 1), limit: 500 });
      if (!page.size) break;
      const keys = [...page.keys()];
      const recs = await this.getMany(keys.map((k) => 'r:' + k.slice(18)));
      let stopped = false;
      for (const k of keys) {
        const r = recs.get('r:' + k.slice(18));
        if (r && !fits(r)) { more = true; stopped = true; break; }
        start = k;
      }
      if (stopped || page.size < 500) break;
    }
    return more ? { records: out, more: true, cursor: 'X|' + start, ver } : { records: out, more: false, ver: meta.ver };
  }
  // A phone sharing its changes and catching up. body: { v: 2, ver, cursor, records }.
  // Phones from before version 33 send everything and get everything back in one reply.
  async sync(token, body, enforce) {
    if (!(await this.meta())) return { error: 'no farm' };
    if (!token) return { error: 'closed' };   // every phone has its own farm token now
    const me = await this.auth(token);
    if (!me) return { error: 'not member', why: await this.whyOut(token) };
    // The farm's change number is read only now. Checking the token lets another phone's sync run in between, and with
    // an older number two phones' records would share one and a third phone could miss some of them.
    // From here on only the farm's own storage is waited for, so nothing else gets in between.
    const meta = await this.meta();
    if (!meta) return { error: 'no farm' };
    const newName = cleanName(body.myName, 40);
    if (newName && newName !== me.name) {
      const list = await this.members(), mine = list.find((m) => m.id === me.id);
      if (mine) { mine.name = newName; await this.putMembers(list); }
    }
    await this.readyMeta(meta);
    const farm = await this.info(me, enforce);
    if (meta.pendingRecovery && meta.pendingRecovery.member === me.id && me.role === 'owner') {
      // Shown on the new owner's phone: sent at each sync until that phone says it arrived (older app versions: once)
      if (!body.recGot) farm.recovery = meta.pendingRecovery.code;
      if (body.recGot || !body.rec) { delete meta.pendingRecovery; await this.ctx.storage.put('meta', meta); }
    }
    // The new owner phone is in: the recovery code it used is finished
    let dropRec = '';
    if (meta.usedRecovery && me.role === 'owner') {
      dropRec = meta.usedRecovery.hash;
      delete meta.usedRecovery;
      await this.ctx.storage.put('meta', meta);
    }
    const ver = Number(body.ver) || 0;
    const records = Array.isArray(body.records) ? body.records : null;
    const before = meta.ver;
    const got = records ? await this.takeRecords(meta, records, enforce, ver) : { taken: 0, refused: { future: 0, bad: 0, full: 0, limited: 0, old: 0 }, newJobs: [] };
    // The day's backup is taken once the phone has sent all its pieces, not halfway through
    if (!body.upMore) await this.dailyBackup(meta);
    const base = { ...(dropRec ? { dropRec } : {}), ...(got.heldIds && got.heldIds.length ? { heldIds: got.heldIds } : {}), now: Date.now(), farm, newJobs: got.newJobs, members: farm.members.map((m) => m.id), taken: got.taken, refused: got.refused,
      limited: got.refused.limited > 0, counts: { live: meta.live, max: MAX_LIVE } };
    if (body.v !== 2) {
      // Old app version: everything, in one reply
      if (!records && ver === meta.ver) return { same: true, ver: meta.ver, ...base };
      const all = [];
      await this.eachRecord((r) => { all.push(pub(r)); });
      return { ver: meta.ver, records: all, ...base };
    }
    const cursor = typeof body.cursor === 'string' ? body.cursor.slice(0, 200) : '';
    // Up to date before this phone's own changes went in: nothing to send back
    if (!cursor && (ver === meta.ver || (ver === before && got.taken))) return { same: true, ver: meta.ver, more: false, ...base };
    const page = await this.pageOut(meta, ver, cursor);
    return { ...page, ...base };
  }
  // The farm's logo, shown on the Home screen of every phone on the farm. Only the owner changes it.
  // image: a small picture as a data: address, or '' for no logo.
  async logoSet(token, image) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    if (me.role !== 'owner') return { error: 'owner only' };
    if (typeof image !== 'string') return { error: 'bad image' };
    if (image && (image.length > MAX_LOGO_CHARS || !/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/]+=*$/.test(image))) return { error: 'bad image' };
    const meta = await this.meta();
    meta.logoAt = Date.now();
    if (image) await this.ctx.storage.put('logo', image); else await this.ctx.storage.delete('logo');
    await this.ctx.storage.put('meta', meta);
    return { logoAt: meta.logoAt };
  }
  async logoGet(token) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    const meta = await this.meta();
    return { logoAt: meta.logoAt || 0, image: (await this.ctx.storage.get('logo')) || '' };
  }
  // Who this token belongs to (for tying a phone's notifications to its farm)
  async whoAmI(token) {
    const me = await this.auth(token);
    return me ? { memberId: me.id, key: await hash('tok:' + token) } : { error: 'not member' };
  }
  // Reminders for each member, worked out by a phone on the farm with that member's own settings.
  // lists: { memberId: [{ date, title, body, open }] }. Returns the dates for each member.
  async setReminders(token, lists) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    const ids = await this.memberIds();
    const dates = {}, words = {};
    for (const id of ids) {
      const items = Array.isArray(lists && lists[id]) ? lists[id] : null;
      if (!items) continue;
      const clean = items.filter((x) => x && /^\d{4}-\d{2}-\d{2}$/.test(String(x.date))).sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : 0)).slice(0, 400).map((x) => ({
        date: String(x.date), title: String(x.title || '').slice(0, 200), body: String(x.body || '').slice(0, 400), open: x.open === 'report' ? 'report' : undefined, c: remCode(x.uid || x.title || '')
      }));
      // first: when each reminder first showed up, so an iPhone that is closed can be told about just the new ones
      const had = new Map((((await this.ctx.storage.get('rem:' + id)) || {}).items || []).map((x) => [x.date + '|' + x.c, x.first || 1]));
      clean.forEach((x) => { x.first = had.get(x.date + '|' + x.c) || Date.now(); });
      await this.ctx.storage.put('rem:' + id, { at: Date.now(), items: clean });
      dates[id] = [...new Set(clean.map((x) => x.date))].sort().slice(0, MAX_DATES);
      // The words for each day, for iPhones that do not have them yet
      const day = {};
      clean.forEach((x) => { (day[x.date] = day[x.date] || []).push(x); });
      words[id] = {};
      dates[id].slice(0, 130).forEach((d) => {
        words[id][d] = day[d].slice(0, 40).map((x) => ({ title: x.title.slice(0, 100), body: x.body.slice(0, 200), open: x.open || '', c: x.c, first: x.first }));
      });
    }
    return { dates, words };
  }
  // A member's reminders for some days (the phone asks when a daily reminder arrives)
  async remindersFor(token, days) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    const r = (await this.ctx.storage.get('rem:' + me.id)) || { items: [] };
    return { items: r.items.filter((x) => days.includes(x.date)) };
  }
  // Once a day, keep a copy of the farm's records, in pieces small enough to store; keep 30 days.
  async dailyBackup(meta) {
    const day = new Date().toISOString().slice(0, 10);
    if (meta.backupDay === day) { if (meta.vaultDay !== day) await this.schedule(Date.now() + 5000); return; }
    let part = [], parts = 0, count = 0;
    const cutoff = Date.now() - GONE_DAYS * 86400000, purge = [];
    let purgeSv = meta.purgeSv || 0;
    const flush = async () => { if (part.length) { await this.ctx.storage.put('bk:' + day + ':' + parts, part); parts++; part = []; } };
    await this.eachRecord(async (r, k) => {
      if (r.deleted) {
        if ((r.updated || 0) < cutoff) { purge.push(k); if (r.sv !== undefined) { purge.push('x:' + pad15(r.sv) + ':' + r.id); purgeSv = Math.max(purgeSv, r.sv); } }
        return;
      }
      part.push(pub(r)); count++;
      if (part.length >= BACKUP_PART) await flush();
    });
    // Delete markers more than a year old are cleared out (phones that synced since then already have them)
    if (purge.length) {
      await this.delMany(purge);
      meta.total = Math.max(0, (meta.total || 0) - purge.filter((k) => k.startsWith('r:')).length);
      meta.purgedTo = Math.max(meta.purgedTo || 0, cutoff);
      meta.purgeSv = purgeSv;
      await this.ctx.storage.put('meta', meta);
    }
    // Nothing on the farm yet (or nothing has arrived yet today): no empty backup; try again on a later sync
    if (!count) return;
    await flush();
    await this.ctx.storage.put('bkday:' + day, { count, parts, at: Date.now() });
    meta.backupDay = day;
    await this.ctx.storage.put('meta', meta);
    await this.schedule(Date.now() + 5000);        // the second copy is made right after, without slowing this sync
    const days = [...(await this.ctx.storage.list({ prefix: 'bkday:' })).keys()].map((k) => k.slice(6)).sort();
    for (const old of days.slice(0, Math.max(0, days.length - BACKUP_DAYS))) {
      const info = await this.ctx.storage.get('bkday:' + old);
      const keys = [];
      for (let i = 0; i < ((info && info.parts) || 0); i++) keys.push('bk:' + old + ':' + i);
      await this.delMany(keys);
      await this.ctx.storage.delete('bkday:' + old);
    }
  }
  async backupList(token) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    if (me.role !== 'owner') return { error: 'owner only' };
    const list = await this.ctx.storage.list({ prefix: 'bkday:' });
    const days = new Map([...list.entries()].map(([k, v]) => [k.slice(6), [v.count, v.at || 0]]));
    // Days that are only in the second copy count too
    try { for (const d of await this.vault((await this.meta()).farmId).days()) if (!days.has(d.date)) days.set(d.date, [d.count, 0]); } catch (e) {}
    return { days: [...days].map(([date, [count, at]]) => ({ date, count, at })).sort((a, b) => (a.date < b.date ? 1 : -1)).slice(0, BACKUP_DAYS) };
  }
  // from: the stored piece to start at (the app asks again with `next` until there is none), or null for the whole day at once
  async backupGet(token, day, from) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    if (me.role !== 'owner') return { error: 'owner only' };
    const info = await this.ctx.storage.get('bkday:' + day);
    if (from !== null) return this.backupPart(day, info, from);
    if (info && info.count > WHOLE_BACKUP) return { error: 'too big' };
    let records = [], whole = !!info;
    for (let i = 0; info && i < info.parts; i++) { const p = await this.ctx.storage.get('bk:' + day + ':' + i); if (p) records = records.concat(p); else whole = false; }
    if (whole) return { records };
    // Missing or damaged here: read the second copy
    try {
      const v = this.vault((await this.meta()).farmId), d = (await v.days()).find((x) => x.date === day);
      if (d && d.count > WHOLE_BACKUP) return { error: 'too big' };
      if (d) {
        records = [];
        for (let i = 0; i < d.parts; i += VAULT_BATCH) (await v.read(day, i)).forEach((p) => { records = records.concat(p); });
        return { records };
      }
    } catch (e) {}
    return info ? { records } : { error: 'no backup' };
  }
  async backupPart(day, info, from) {
    let v = null, d = info;
    if (!d) {
      try { v = this.vault((await this.meta()).farmId); d = (await v.days()).find((x) => x.date === day); } catch (e) {}
      if (!d) return { error: 'no backup' };
    }
    let records = [], bytes = 0, i = from;
    while (i < d.parts && records.length < PAGE_RECORDS && bytes < PAGE_BYTES) {
      let p = info ? await this.ctx.storage.get('bk:' + day + ':' + i) : null;
      // Missing here: the second copy has the same pieces
      if (!p) { try { v = v || this.vault((await this.meta()).farmId); p = (await v.read(day, i, 1))[0]; } catch (e) {} }
      if (p) { records = records.concat(p); bytes += JSON.stringify(p).length; }
      i++;
    }
    return i < d.parts ? { records, next: i, parts: d.parts } : { records };
  }
  // Before farm accounts: create an empty shared space for a share code
  async create() {
    if (!(await this.rawMeta())) await this.ctx.storage.put('meta', { created: Date.now(), ver: 1 });
    return true;
  }
}
function shareCode(v) {
  const code = String(v || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  return /^[A-Z0-9]{12}$/.test(code) ? code : null;
}
function inviteCode(v) {
  const code = String(v || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  return /^[A-Z0-9]{8}$/.test(code) ? code : null;
}
function recoveryCode(v) {
  const code = String(v || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  return /^[A-Z0-9]{16}$/.test(code) ? code : null;
}

/* ---------- web addresses the app talks to ---------- */
function cors(request) {
  const origin = request.headers.get('Origin') || '';
  const ok = ALLOWED_ORIGINS.includes(origin) || /^http:\/\/localhost(:\d+)?$/.test(origin);
  return {
    'Access-Control-Allow-Origin': ok ? origin : ALLOWED_ORIGINS[0],
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '86400',
    Vary: 'Origin'
  };
}
// A simple brake on guessing invite and recovery codes: at most 20 tries per 10 minutes from one address.
// Only wrong codes count (a whole crew joining on the farm's Wi-Fi is fine); making a farm always counts.
const tries = new Map();
const ipOf = (request) => ipKey(request.headers.get('CF-Connecting-IP'));
const trySlot = () => Math.floor(Date.now() / 600000);
let keySaid = { at: 0, key: '' };      // the last answer of /apple/keycheck
function tooMany(request) { return countTry(tries, ipOf(request), trySlot(), 19, false); }
function noteTry(request) { countTry(tries, ipOf(request), trySlot(), 19, true); }
// The reminders an iPhone says it has set: { day: [codes] }
function remIds(v) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const out = {};
  for (const d of Object.keys(v).slice(0, 130)) if (isISO(d) && Array.isArray(v[d])) out[d] = v[d].filter((x) => typeof x === 'string' && /^[a-z0-9]{1,8}$/.test(x)).slice(0, 200);
  return out;
}
function reply(request, data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json', ...cors(request) } });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const store = env.STORE.get(env.STORE.idFromName('main'));
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(request) });

    if (request.method === 'GET' && url.pathname === '/') return reply(request, { ok: true, service: 'sow-tracker-notify' });
    if (request.method === 'GET' && url.pathname === '/key') return reply(request, { key: await store.publicKey() });

    // Tell the other phones on the farm about jobs that were just added
    async function jobNotices(out, farmId, body) {
      const newJobs = out.newJobs || [], members = out.members || null;
      delete out.newJobs; delete out.members;
      if (!newJobs.length) return;
      const fp = await hash('farm:' + farmId);
      const from = typeof body.endpoint === 'string' ? body.endpoint : '';
      const note = store.notifyFarm(fp, newJobs, from, 'job', members);
      if (ctx) ctx.waitUntil(note); else await note;
    }
    const later = (p) => { if (ctx) ctx.waitUntil(p); else return p; };
    if (request.method === 'POST') {
      let body;
      if (Number(request.headers.get('content-length') || 0) > MAX_BODY_BYTES) return reply(request, { error: 'too big' }, 413);
      // Read the body ourselves, so a request sent without a stated length cannot be bigger than allowed
      try {
        const raw = await request.arrayBuffer();
        if (raw.byteLength > MAX_BODY_BYTES) return reply(request, { error: 'too big' }, 413);
        body = JSON.parse(new TextDecoder().decode(raw));
      } catch (e) { return reply(request, { error: 'bad request' }, 400); }
      if (!body || typeof body !== 'object') return reply(request, { error: 'bad request' }, 400);
      if (url.pathname === '/share/create' || url.pathname === '/share/sync') {
        const code = shareCode(body && body.code);
        if (!code) return reply(request, { error: 'bad code' }, 400);
        // Old-style shared spaces (no farm token) are closed; phones move onto farm accounts with /farm/upgrade.
        return reply(request, { error: 'use farm accounts' }, 410);
      }
      // Is the Sign in with Apple key set up right? Says yes or what is wrong, never the key. Apple is asked at most once a minute.
      if (url.pathname === '/apple/keycheck') {
        if (Date.now() - keySaid.at > 60000) keySaid = { at: Date.now(), key: await checkAppleKey(env, BUNDLE_ID) };
        return reply(request, { ok: true, key: keySaid.key });
      }
      // ---- App Store notices (renewals, cancellations, refunds), sent by Apple's servers ----
      if (url.pathname === '/apple/notify') {
        try {
          const note = await verifyAppleJWS(body.signedPayload);
          const d = note.data || {};
          if (d.bundleId === BUNDLE_ID && d.signedTransactionInfo) {
            const tx = await verifyAppleJWS(d.signedTransactionInfo);
            let renewal = null;
            try { if (d.signedRenewalInfo) renewal = await verifyAppleJWS(d.signedRenewalInfo); } catch (e) {}
            // A refund is remembered by itself, so the payment cannot be used again on another farm
            const tid = String(tx.transactionId || '');
            if (tid && tx.bundleId === BUNDLE_ID) { if (tx.revocationDate) await store.setIndex('off:' + tid, '1'); else if (note.notificationType === 'REFUND_REVERSED') await store.delIndex('off:' + tid); }
            const farmId = tx.originalTransactionId ? await payFarm(store, tx) : null;
            if (farmId && tx.bundleId === BUNDLE_ID && PLAN_PRODUCTS.includes(tx.productId)) {
              await env.FARM.get(env.FARM.idFromName('farm:' + farmId)).applyApple(tx, renewal);
            }
          }
          return reply(request, { ok: true });
        } catch (e) { return reply(request, { error: 'bad notice' }, 400); }
      }
      // ---- Accounts: email and password, or Apple ----
      if (url.pathname.startsWith('/account/')) {
        const what = url.pathname.slice(9), farmOf = (id) => env.FARM.get(env.FARM.idFromName('farm:' + id));
        const acctOf = (id) => env.ACCOUNT.get(env.ACCOUNT.idFromName('acct:' + id));
        const loginOf = (key) => env.ACCOUNT.get(env.ACCOUNT.idFromName('login:' + key));
        const signedIn = async (id, name) => { const a = await acctOf(id).signIn(name); return { ok: true, session: id + '.' + a.token, name: a.name, email: a.email, isNew: a.isNew }; };
        // Takes farm keys away from someone's phones (all but the one with this token when others is true), and their alerts with them
        const cutPhones = async (farmId, who, token, others) => {
          const left = await farmOf(farmId).letGo(who, token, others);
          if (!left) return;
          if (left.invite) { await store.delIndex('inv:' + left.oldInvite); await store.setIndex('inv:' + left.invite, farmId); }
          await store.keepKeys(await hash('farm:' + farmId), left.memberId, left.keys, others);
        };
        const auds = [BUNDLE_ID].concat(env.APPLE_WEB_ID ? [env.APPLE_WEB_ID] : []);
        if (what === 'signin') {
          if (tooMany(request)) return reply(request, { error: 'too many tries' }, 429);
          let who;
          try { who = await verifyAppleId(body.idToken, body.nonce, auds); }
          catch (e) {
            if (e.message === 'apple down') return reply(request, { error: 'apple down' }, 503);
            noteTry(request); return reply(request, { error: 'bad sign-in' }, 403);
          }
          const key = await hash('apple:' + who.sub), id = (await loginOf(key).loginTo()) || key;
          const out = await signedIn(id, body.name);
          await acctOf(id).addLogin(key, '');
          return reply(request, out);
        }
        // Where a password was typed, so wrong ones are counted for that place (kept as a fingerprint, for minutes)
        const from = (await hash('ip:' + ipOf(request))).slice(0, 12);
        const email = cleanEmail(body.email), mailKey = email ? await hash('email:' + email) : '';
        if (['create', 'login', 'forgot'].includes(what)) {
          if (tooMany(request)) return reply(request, { error: 'too many tries' }, 429);
          if (!email) return reply(request, { error: 'bad email' }, 400);
          if (what === 'create') {
            if (!goodKey(body.password)) return reply(request, { error: 'bad password' }, 400);
            noteTry(request);
            const id = await hash('acct:' + randomToken());
            if (!(await loginOf(mailKey).loginMake(id, body.password))) return reply(request, { error: 'exists' }, 409);
            const out = await signedIn(id, body.name);
            await acctOf(id).addLogin(mailKey, email);
            return reply(request, { ...out, email });
          }
          if (what === 'login') {
            const r = await loginOf(mailKey).loginCheck(String(body.password || '').slice(0, 64), from);
            if (r.error) { noteTry(request); return reply(request, { error: r.error }, 403); }
            const out = await signedIn(r.to, '');
            await acctOf(r.to).addLogin(mailKey, email);
            return reply(request, { ...out, email });
          }
          // The answer is the same whether or not the address has an account
          if (!canMail(env)) return reply(request, { error: 'no mail' }, 503);
          noteTry(request);
          const code = await loginOf(mailKey).resetStart(email);
          if (code) ctx.waitUntil(sendMail(env, email, 'Set a new Farrowly password', ['Tap the button to pick a new password for Farrowly.', 'The link works once, for one hour. If you did not ask for this, you can ignore this email. Your password stays the same.'], ['Set a new password', LINK_PAGE + mailKey + '.' + code]));
          return reply(request, { ok: true });
        }
        // From the page an emailed link opens: 'link' looks the link up, 'reset' sets the new password, 'mailok' confirms a new email
        if (['link', 'reset', 'mailok'].includes(what)) {
          if (tooMany(request)) return reply(request, { error: 'too many tries' }, 429);
          const no = () => { noteTry(request); return reply(request, { error: 'bad link' }, 403); }, parts = linkParts(body.link);
          if (!parts) return no();
          const [who, code] = parts;
          if (what === 'link') {
            const email = body.change === true ? ((await acctOf(who).mailWaiting(code)) || {}).email : await loginOf(who).resetFor(code);
            return email ? reply(request, { ok: true, email }) : no();
          }
          if (what === 'reset') {
            if (!goodKey(body.password)) return reply(request, { error: 'bad password' }, 400);
            const r = await loginOf(who).resetUse(code, body.password);
            if (r.error) return no();
            // Whoever knew the old password is signed out everywhere, and an Apple sign-in added before the address was proven is let go
            for (const farmId of await acctOf(r.to).allFarms()) await cutPhones(farmId, r.to, '', true);
            await acctOf(r.to).signOut('', false, true);
            await acctOf(r.to).mailDrop();
            const drop = await acctOf(r.to).proveEmail(who);
            for (const k of drop) await loginOf(k).wipe();
            return reply(request, { ok: true, appleOff: drop.length > 0 });
          }
          const m = await acctOf(who).mailWaiting(code);
          if (!m) return no();
          if (!(await loginOf(m.key).loginPut(who, m.salt, m.pw))) return reply(request, { error: 'exists' }, 409);
          const oldKey = await hash('email:' + m.old);
          await acctOf(who).mailDone(code, oldKey);
          if (oldKey !== m.key) await loginOf(oldKey).wipe();
          if (canMail(env)) ctx.waitUntil(sendMail(env, m.old, 'Your Farrowly email was changed', 'The email you sign in to Farrowly with was changed to a new address.\n\nIf this was not you, write to us: ' + CONTACT + 'support.html'));
          return reply(request, { ok: true, email: m.email });
        }
        // Everything else comes from a phone that is signed in
        const [id, ses] = String(body.session || '').split('.');
        const acct = /^[\w-]{32}$/.test(id || '') && ses ? acctOf(id) : null, me = acct ? await acct.open(ses) : null;
        if (!me) return reply(request, { error: 'signed out' }, 403);
        const have = (Array.isArray(body.have) ? body.have : []).slice(0, PHONE_FARMS)
          .map((f) => ({ farmId: shareCode(f && f.farmId), token: String((f && f.token) || '') })).filter((f) => f.farmId);
        if (what === 'sync') {
          // The phone's farms go on the account, and the account's other farms go to the phone
          const known = (Array.isArray(body.known) ? body.known : []).slice(0, 100).map(shareCode), linked = [], taken = [], farms = [], gone = [], elsewhere = [];
          for (const f of have) {
            const r = await farmOf(f.farmId).claim(f.token, id);
            if (r.error) { if (r.error === 'taken') taken.push(f.farmId); continue; }
            if (r.gone) await store.clearFarm(await hash('farm:' + f.farmId), [r.gone]);
            await store.keepKeys(await hash('farm:' + f.farmId), r.left.memberId, r.left.keys, false);
            linked.push({ farmId: f.farmId, memberId: r.memberId, role: r.role, name: r.name });
          }
          for (const farmId of body.only === true ? [] : me.farms) {      // only: just tie this phone's farms
            if (known.includes(farmId) || have.some((f) => f.farmId === farmId)) continue;
            const r = await farmOf(farmId).openFor(id, farmId, me.name, env.LIMITS === 'on', body.quiet === true);
            if (r.error === 'elsewhere') { elsewhere.push({ farmId, name: r.name }); continue; }
            if (r.error === 'closed') continue;              // deleted, and may still be brought back by its owner
            if (r.error) { gone.push(farmId); continue; }
            if (r.woke) { await wakeFarm(store, farmOf(farmId), farmId, r.woke); delete r.woke; }
            await store.keepKeys(await hash('farm:' + farmId), r.left.memberId, r.left.keys, false);
            delete r.left;
            farms.push({ farmId, ...r });
          }
          await acct.change(linked.map((f) => f.farmId), gone);
          const a = await acct.about();
          return reply(request, { ok: true, name: me.name, email: a.email, apple: a.apple, linked, taken, farms, elsewhere });
        }
        const mine = await acct.about();
        // Proof that it is really them, not just someone holding the phone: their password, or a fresh Apple sign-in
        const prove = async () => {
          if (body.idToken) {
            let who;
            try { who = await verifyAppleId(body.idToken, body.nonce, auds); }
            catch (e) { return { error: e.message === 'apple down' ? 'apple down' : 'bad sign-in' }; }
            const key = await hash('apple:' + who.sub);
            return ((await loginOf(key).loginTo()) || key) === id ? { who } : { error: 'other account' };
          }
          if (!mine.email) return { error: 'wrong' };
          const r = await loginOf(await hash('email:' + mine.email)).loginCheck(String(body.password || '').slice(0, 64), from);
          return r.error ? r : r.to === id ? {} : { error: 'wrong' };
        };
        // Two accounts of the same person become one: everything on the first moves to the second, and the first is closed
        const merge = async (from, to) => {
          const old = await acctOf(from).about();
          for (const farmId of old.farms) {
            const r = await farmOf(farmId).moveAcct(from, to);
            if (r.gone) await store.clearFarm(await hash('farm:' + farmId), [r.gone]);
          }
          await acctOf(to).change(old.farms, []);
          if (old.apple) for (const k of old.logins.length ? old.logins : [from]) { await loginOf(k).loginPoint(to); await acctOf(to).addLogin(k, ''); }
          await acctOf(from).wipe();
        };
        if (what === 'apple') {
          // Add Sign in with Apple to an account made with an email
          let who;
          try { who = await verifyAppleId(body.idToken, body.nonce, auds); }
          catch (e) { return reply(request, { error: e.message === 'apple down' ? 'apple down' : 'bad sign-in' }, 403); }
          const r = mine.email ? await loginOf(await hash('email:' + mine.email)).loginCheck(String(body.password || '').slice(0, 64), from) : { error: 'wrong' };
          if (r.error || r.to !== id) return reply(request, { error: r.error || 'wrong' }, 403);
          const key = await hash('apple:' + who.sub), at = (await loginOf(key).loginTo()) || key, there = at === id ? null : await acctOf(at).about();
          if (there && there.email) return reply(request, { error: 'taken' }, 409);      // already on another email account
          if (there) await merge(at, id);
          else if (at !== id) { await loginOf(key).loginPoint(id); await acct.addLogin(key, ''); }
          return reply(request, { ok: true, merged: !!there });
        }
        if (what === 'password') {
          // Change the password, or add an email and password to an account made with Apple
          if (!mine.email && !email) return reply(request, { error: 'bad email' }, 400);
          if (!goodKey(body.next)) return reply(request, { error: 'bad password' }, 400);
          if (!mine.email) {
            // The address may already be this person's other account: the right password joins the two
            const there = await loginOf(mailKey).loginTo();
            const p = await prove();
            if (p.error) return reply(request, { error: p.error }, 403);
            if (there) {
              const r = await loginOf(mailKey).loginCheck(body.next, from);
              if (r.error) return reply(request, { error: r.error === 'wait' ? 'wait' : 'exists' }, 403);
              await merge(id, r.to);
              return reply(request, { ...(await signedIn(r.to, me.name)), merged: true });
            }
            if (!(await loginOf(mailKey).loginMake(id, body.next))) return reply(request, { error: 'exists' }, 409);
            await acct.addLogin(mailKey, email);
            return reply(request, { ok: true, email });
          }
          const p = await prove();
          if (p.error) return reply(request, { error: p.error }, 403);
          await loginOf(await hash('email:' + mine.email)).loginSet(body.next);
          await acct.mailDrop();
          // Someone who knew the old password must not stay in: every other phone is signed out
          // (an app version before 57 does not say which phone is asking, so there only the sessions end)
          await acct.signOut(ses, true);
          if (Array.isArray(body.have)) for (const farmId of new Set(me.farms.concat(have.map((f) => f.farmId)))) {
            const mine = have.find((f) => f.farmId === farmId);
            await cutPhones(farmId, id, mine ? mine.token : '', true);
          }
          return reply(request, { ok: true, email: mine.email, others: true });
        }
        if (what === 'email') {
          // Change the email: nothing changes until the link sent to the new address is tapped
          if (!email || !mine.email) return reply(request, { error: 'bad email' }, 400);
          if (!goodKey(body.next)) return reply(request, { error: 'bad password' }, 400);
          if (email === mine.email) return reply(request, { error: 'same email' }, 400);
          if (!canMail(env)) return reply(request, { error: 'no mail' }, 503);
          const p = await prove();
          if (p.error) return reply(request, { error: p.error }, 403);
          if (await loginOf(mailKey).loginTo()) return reply(request, { error: 'exists' }, 409);
          const code = await acct.mailAsk(email, mailKey, body.next);
          if (!code) return reply(request, { error: 'slow mail' }, 429);
          const went = await sendMail(env, email, 'Confirm your new Farrowly email', ['Tap the button to start signing in to Farrowly with this email address.', 'The link works for one hour. If you did not ask for this, you can ignore this email.'], ['Use this email', LINK_PAGE + 'm.' + id + '.' + code]).catch(() => false);
          return went ? reply(request, { ok: true, waiting: email }) : reply(request, { error: 'mail failed' }, 502);
        }
        if (what === 'signout' || what === 'others') {
          const others = what === 'others';
          for (const farmId of new Set(me.farms.concat(have.map((f) => f.farmId)))) {
            const mine = have.find((f) => f.farmId === farmId);
            if (mine || others) await cutPhones(farmId, id, mine ? mine.token : '', others);
          }
          await acct.signOut(ses, others);
          return reply(request, { ok: true });
        }
        if (what === 'delete') {
          const p = await prove(), who = p.who;
          if (p.error) return reply(request, { error: p.error }, 403);
          const own = [];
          for (const farmId of me.farms) { const p = await farmOf(farmId).peek(id); if (p && p.role === 'owner' && !p.deleted) own.push(p.name); }
          if (own.length) return reply(request, { error: 'owner', farms: own }, 409);
          for (const farmId of me.farms) {
            const r = await farmOf(farmId).forget(id);
            if (r.error) return reply(request, { error: 'owner', farms: [] }, 409);
            if (r.gone) await store.clearFarm(await hash('farm:' + farmId), [r.gone]);
          }
          for (const k of mine.logins) await loginOf(k).wipe();
          await acct.wipe();
          if (!who) return reply(request, { ok: true, revoked: !mine.apple });
          const redirect = who.aud === env.APPLE_WEB_ID ? CONTACT : '';
          return reply(request, { ok: true, revoked: await revokeAppleId(env, who.aud, String(body.code || ''), redirect) });
        }
        return reply(request, { error: 'not found' }, 404);
      }
      // ---- Farm accounts ----
      if (url.pathname.startsWith('/farm/')) {
        const enforce = env.LIMITS === 'on';
        const farmOf = (id) => env.FARM.get(env.FARM.idFromName('farm:' + id));
        const action = url.pathname.slice(6);
        const name = cleanName(body.name, 40);
        if (['create', 'join', 'recover', 'upgrade'].includes(action) && tooMany(request)) return reply(request, { error: 'too many tries' }, 429);
        if (action === 'create') {
          // rid: made up by the phone for this one farm, so asking again after a lost answer does not make a second farm
          const rid = typeof body.rid === 'string' && /^[a-z0-9]{20,40}$/i.test(body.rid) ? await hash('rid:' + body.rid) : '';
          const before = rid ? await store.getIndex('mk:' + rid) : null;
          if (before) {
            const a = await farmOf(before).setupAgain(rid, body.farmName, name);
            if (!a.error) {
              await store.delIndex('rec:' + a.oldRecoveryHash); await store.setIndex('rec:' + a.recoveryHash, before);
              return reply(request, { ok: true, farmId: before, invite: a.invite, recovery: a.recovery, token: a.token, memberId: a.memberId });
            }
          }
          const farmId = randomCode(12), invite = randomCode(8), recovery = randomCode(16);
          const rh = await hash('rec:' + recovery);
          const out = await farmOf(farmId).setup(farmId, body.farmName, name, 'free', invite, rh, before ? '' : rid);
          noteTry(request);
          if (out.error) return reply(request, out, 409);
          await store.setIndex('inv:' + invite, farmId);
          await store.setIndex('rec:' + rh, farmId);
          if (rid && !before) await store.setIndex('mk:' + rid, farmId);
          await store.setIndex('tok:' + await farmAccountToken(farmId), farmId);   // so Apple's first notice finds this farm
          return reply(request, { ok: true, farmId, invite, recovery, ...out });
        }
        if (action === 'join') {
          const code = inviteCode(body.invite);
          const farmId = code ? await store.getIndex('inv:' + code) : null;
          if (!farmId) { noteTry(request); return reply(request, { error: 'bad invite' }, 404); }
          const device = typeof body.device === 'string' && /^[a-z0-9]{16,40}$/i.test(body.device) ? await hash('dev:' + farmId + ':' + body.device) : '';
          const out = await farmOf(farmId).join(name, enforce, device, code);
          return out.error ? reply(request, out, out.error === 'upgrade' ? 402 : out.error === 'people full' ? 409 : 404) : reply(request, { ok: true, farmId, ...out });
        }
        if (action === 'recover') {
          const code = recoveryCode(body.recovery);
          const rh = code ? await hash('rec:' + code) : '';
          const farmId = rh ? await store.getIndex('rec:' + rh) : null;
          if (!farmId) { noteTry(request); return reply(request, { error: 'bad recovery' }, 404); }
          const out = await farmOf(farmId).recover(rh, name, farmId);
          if (out.error) { noteTry(request); return reply(request, out, 404); }
          for (const h of out.drop) await store.delIndex('rec:' + h);
          await store.setIndex('rec:' + out.recoveryHash, farmId);
          await store.delIndex('inv:' + out.oldInvite); await store.setIndex('inv:' + out.invite, farmId);
          if (out.gone.length) await store.clearFarm(await hash('farm:' + farmId), out.gone);
          if (out.woke) await wakeFarm(store, farmOf(farmId), farmId, out.woke);
          return reply(request, { ok: true, farmId, token: out.token, memberId: out.memberId, recovery: out.recovery });
        }
        if (action === 'upgrade') {
          const code = shareCode(body.code);
          if (!code) return reply(request, { error: 'bad code' }, 400);
          const out = await farmOf(code).upgrade(code, name);
          if (out.error) { noteTry(request); return reply(request, out, 404); }
          await store.setIndex('inv:' + out.invite, code);
          delete out.invite;
          return reply(request, { ok: true, farmId: code, ...out });
        }
        const farmId = shareCode(body.farmId);
        if (!farmId) return reply(request, { error: 'bad farm' }, 400);
        const farm = farmOf(farmId);
        if (action === 'undelete') {
          const out = await farm.undelete(String(body.token || ''));
          if (out.error) return reply(request, out, out.error === 'no farm' ? 404 : 403);
          if (out.woke) await wakeFarm(store, farm, farmId, out.woke);
          return reply(request, { ok: true, memberId: out.memberId });
        }
        if (action === 'sync') {
          const records = Array.isArray(body.records) ? body.records.slice(0, body.v === 2 ? MAX_UPLOAD : MAX_RECORDS) : null;
          const out = await farm.sync(String(body.token || ''), { v: body.v, ver: body.ver, cursor: body.cursor, records, upMore: body.upMore === true, rec: body.rec === 1, recGot: body.recGot === true, myName: body.myName }, enforce);
          if (out.error) return reply(request, out, out.error === 'not member' ? 403 : 404);
          if (out.dropRec) { await store.delIndex('rec:' + out.dropRec); delete out.dropRec; }
          await jobNotices(out, farmId, body);
          return reply(request, { ok: true, ...out });
        }
        if (action === 'plan') {
          // The iPhone app sends the Apple-signed record of a Farm plan purchase (or a renewal it found)
          let tx;
          try { tx = await verifyAppleJWS(body.jws); } catch (e) { return reply(request, { error: 'bad purchase' }, 400); }
          if (tx.bundleId !== BUNDLE_ID || !PLAN_PRODUCTS.includes(tx.productId)) return reply(request, { error: 'bad purchase' }, 400);
          const otid = String(tx.originalTransactionId || '');
          if (!otid) return reply(request, { error: 'bad purchase' }, 400);
          if (tx.revocationDate) await store.setIndex('off:' + String(tx.transactionId || ''), '1');
          else if (await store.getIndex('off:' + String(tx.transactionId || ''))) tx.revocationDate = Date.now();      // refunded since this record was made
          const mine = await farmAccountToken(farmId), tok = String(tx.appAccountToken || '').toLowerCase(), token = String(body.token || '');
          let from = await payFarm(store, tx);
          if (from === farmId || (!from && tok === mine)) from = '';
          else {
            // Bought for another farm. That farm is gone, or was never set (bought outside the app): this farm can have it.
            // Otherwise the person who pays can move it here, when they ask for that and own this farm.
            const free = !from && (!tok || (await store.getIndex('tok:' + tok)) === 'gone');
            if (!free && body.move !== true) return reply(request, { error: 'other farm' }, 409);
            const may = await farm.applePlan(token, null, true);
            if (may.error) return reply(request, may, 403);
            if (from) await farmOf(from).dropApple(otid);
            if (tok === mine) await store.delIndex('mv:' + otid + '|' + tok);
            else await store.setIndex('mv:' + otid + '|' + tok, farmId);
          }
          const out = await farm.applePlan(token, tx);
          if (out.error) return reply(request, out, 403);
          if (tok === mine) await store.setIndex('tok:' + mine, farmId);
          await store.setIndex('sub:' + otid, farmId);
          return reply(request, { ok: true, moved: !!from, ...out });
        }
        if (action === 'reminders') {
          const out = await farm.setReminders(String(body.token || ''), body.lists && typeof body.lists === 'object' ? body.lists : {});
          if (out.error) return reply(request, out, 403);
          await later(store.setFarmDates(await hash('farm:' + farmId), out.dates, out.words));
          return reply(request, { ok: true, members: Object.keys(out.dates).length });
        }
        if (action === 'today') {
          const days = (Array.isArray(body.days) ? body.days : []).filter((d) => /^\d{4}-\d{2}-\d{2}$/.test(String(d))).slice(0, 7);
          const out = await farm.remindersFor(String(body.token || ''), days);
          return out.error ? reply(request, out, 403) : reply(request, { ok: true, ...out });
        }
        if (action === 'admin') {
          const out = await farm.admin(String(body.token || ''), String(body.action || ''), String(body.target || ''), body.value);
          if (out.error) return reply(request, out, 403);
          if (out.oldInvite) await store.delIndex('inv:' + out.oldInvite);
          if (out.invite && !out.deleted) await store.setIndex('inv:' + out.invite, farmId);
          if (out.dropRecovery) await store.delIndex('rec:' + out.dropRecovery);
          if (out.recoveryHash && !out.deleted) {
            if (out.oldRecoveryHash) await store.delIndex('rec:' + out.oldRecoveryHash);
            await store.setIndex('rec:' + out.recoveryHash, farmId);
          }
          const fp = await hash('farm:' + farmId);
          if (out.removed) await store.clearFarm(fp, out.removed);
          if (out.deleted) {
            await store.delIndex('inv:' + out.invite);   // nobody joins it; the recovery code still brings it back
            await freePays(store, farmId, out.pays);
            await store.clearFarm(fp, null);
          }
          return reply(request, { ok: true, deleted: !!out.deleted, until: out.until, invite: out.deleted ? undefined : out.invite, recovery: out.recovery });
        }
        if (action === 'logo') {
          const out = body.image !== undefined
            ? await farm.logoSet(String(body.token || ''), body.image)
            : await farm.logoGet(String(body.token || ''));
          return out.error ? reply(request, out, out.error === 'bad image' ? 400 : 403) : reply(request, { ok: true, ...out });
        }
        if (action === 'backups') {
          const out = await farm.backupList(String(body.token || ''));
          return out.error ? reply(request, out, 403) : reply(request, { ok: true, ...out });
        }
        if (action === 'backup') {
          const day = /^\d{4}-\d{2}-\d{2}$/.test(String(body.date)) ? String(body.date) : '';
          const out = await farm.backupGet(String(body.token || ''), day, Number.isInteger(body.from) && body.from >= 0 ? body.from : null);
          return out.error ? reply(request, out, 404) : reply(request, { ok: true, ...out });
        }
        if (action === 'chat') {
          const pic = body.photo && typeof body.photo === 'object' ? body.photo : null;
          const out = body.text != null || pic
            ? await farm.chatSend(String(body.token || ''), body.text, body.id, pic)
            : await farm.chatSince(String(body.token || ''), body.since);
          if (out.error) return reply(request, out, out.error === 'not member' ? 403 : 400);
          if (out.msg && out.fresh) {
            const fp = await hash('farm:' + farmId);
            const from = typeof body.endpoint === 'string' ? body.endpoint : '';
            const members = await farm.memberIds();
            const said = !out.msg.photo ? out.msg.text : out.msg.photo.cap ? 'Sent a photo: ' + out.msg.photo.cap : 'Sent a photo';
            const short = said.slice(0, 200).replace(/[\ud800-\udbff]$/, '');
            await later(store.notifyFarm(fp, [{ text: short, by: out.msg.by, byId: out.msg.byId }], from, 'chat', members));
          }
          delete out.fresh;
          return reply(request, { ok: true, ...out });
        }
        if (action === 'photo') {
          const out = await farm.photoGet(String(body.token || ''), body.id);
          if (out.error) return reply(request, out, out.error === 'not member' ? 403 : 404);
          return reply(request, { ok: true, ...out });
        }
        if (action === 'report') {
          const out = await farm.chatReport(String(body.token || ''), body.id);
          if (out.error) return reply(request, out, out.error === 'not member' ? 403 : 404);
          return reply(request, { ok: true, mailed: await store.addReport(out.report, out.photo) });
        }
        if (action === 'leave') {
          const out = await farm.leave(String(body.token || ''));
          if (out.error) return reply(request, out, 403);
          const fp = await hash('farm:' + farmId);
          if (out.empty) {
            if (out.invite) await store.delIndex('inv:' + out.invite);
            await freePays(store, farmId, out.pays);
            await store.clearFarm(fp, null);
          } else await store.clearFarm(fp, [out.memberId]);
          return reply(request, { ok: true, empty: out.empty });
        }
        return reply(request, { error: 'not found' }, 404);
      }

      const endpoint = body && body.endpoint;
      if (typeof endpoint !== 'string' || endpoint.length > 2000 || !validEndpoint(endpoint)) return reply(request, { error: 'bad endpoint' }, 400);

      if (url.pathname === '/sync') {
        const dates = Array.isArray(body.dates)
          ? [...new Set(body.dates.filter((d) => typeof d === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(d)))].sort().slice(0, MAX_DATES)
          : [];
        const tz = typeof body.tz === 'string' && validZone(body.tz) ? body.tz : 'America/Chicago';
        const hour = Number.isInteger(body.hour) && body.hour >= 0 && body.hour <= 23 ? body.hour : 8;
        // A phone is tied to its farm (for chat and job notifications) only when its farm token checks out
        let farmTag = null;
        const farmCode = shareCode(body.farmId);
        if (farmCode && body.token) {
          const who = await env.FARM.get(env.FARM.idFromName('farm:' + farmCode)).whoAmI(String(body.token));
          if (who.memberId) farmTag = { fp: await hash('farm:' + farmCode), member: who.memberId, key: who.key };
        }
        const ok = await store.saveSub(endpoint, dates, tz, hour, farmTag, body.jobs !== false, body.chat !== false, request.headers.get('CF-Connecting-IP'),
          Array.isArray(body.have) ? [...new Set(body.have.filter((d) => typeof d === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(d)))].slice(0, 130) : null,
          { ids: remIds(body.ids), hide: (Array.isArray(body.hide) ? body.hide : []).filter((x) => typeof x === 'string' && /^[A-Z0-9]{4,20}$/i.test(x)).slice(0, 100), was: typeof body.was === 'string' && body.was.length < 2000 && validEndpoint(body.was) ? body.was : '' });
        if (ok === 'slow') return reply(request, { error: 'too many' }, 429);
        return ok ? reply(request, { ok: true, dates: dates.length, ...(await store.needsNew(endpoint) ? { renew: true } : {}) }) : reply(request, { error: 'full' }, 429);
      }
      if (url.pathname === '/test') {
        const status = await store.test(endpoint);
        const why = await store.lastTestWhy();
        return reply(request, { ok: status >= 200 && status < 300, status, ...(why ? { why } : {}) });
      }
      if (url.pathname === '/inbox') return reply(request, { ok: true, messages: await store.takeInbox(endpoint) });
      if (url.pathname === '/status') return reply(request, { ok: true, ...(await store.info(endpoint)) });
      if (url.pathname === '/off') {
        await store.removeSub(endpoint);
        return reply(request, { ok: true });
      }
    }
    return reply(request, { error: 'not found' }, 404);
  },

  async scheduled(controller, env, ctx) {
    const store = env.STORE.get(env.STORE.idFromName('main'));
    ctx.waitUntil(store.sendDue());
  }
};
