// Sow Tracker online service: notifications, and farm accounts that keep a farm's records in step across its phones.
//
// What it stores for each phone: the phone's push address, its time zone, and a
// list of DATES on which something is due. It never receives sow names, boars or
// records. The phone itself fills in the details when the notification arrives.
//
// Once an hour it checks each phone: if today (in that phone's time zone) is on
// its list and it is the reminder hour (8 AM) or later, it sends one silent "wake up" push. The app
// on the phone then shows the notification with the sow details.

import { DurableObject } from 'cloudflare:workers';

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
async function hash(text) {
  return b64url(await crypto.subtle.digest('SHA-256', enc.encode(text))).slice(0, 32);
}
function validEndpoint(url) {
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

/* ---------- storage and sending (one shared object) ---------- */
const FARM_PHONES_MAX = 300;   // phones with notifications on, per farm
const GIVE_UP_STATUS = [400, 403, 404, 410, 413];   // the push service will never take this phone again
const MAX_FAILS = 72;          // about 3 days of failed hourly tries, then the phone is dropped (it signs up again when the app opens)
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

  // Which phones belong to which farm: fs:<farm fingerprint> -> list of sub ids
  async farmSubs(fp) { return fp ? ((await this.ctx.storage.get('fs:' + fp)) || []) : []; }
  async setFarmSubs(fp, ids) { if (ids.length) await this.ctx.storage.put('fs:' + fp, ids); else await this.ctx.storage.delete('fs:' + fp); }
  async tagSub(id, oldFp, newFp) {
    if (oldFp === newFp) return true;
    if (oldFp) await this.setFarmSubs(oldFp, (await this.farmSubs(oldFp)).filter((x) => x !== id));
    if (newFp) {
      const ids = await this.farmSubs(newFp);
      if (!ids.includes(id)) {
        if (ids.length >= FARM_PHONES_MAX) return false;
        ids.push(id); await this.setFarmSubs(newFp, ids);
      }
    }
    return true;
  }

  // farm: { fp, member } when the phone proved it is on a farm (its farm token was checked), else null.
  // jobs / chat: whether this phone wants a notification when someone adds a job / sends a chat message.
  async saveSub(endpoint, dates, tz, hour, farm, jobs, chat) {
    const id = 'sub:' + await hash(endpoint);
    const existing = await this.ctx.storage.get(id);
    if (!existing) {
      const count = (await this.ctx.storage.get('subCount')) || (await this.ctx.storage.list({ prefix: 'sub:' })).size;
      if (count >= MAX_PHONES) return false;
      await this.ctx.storage.put('subCount', count + 1);
    }
    const fp = farm ? farm.fp : '';
    if (!(await this.tagSub(id, existing ? existing.farm || '' : '', fp))) return false;
    await this.ctx.storage.put(id, { endpoint, dates, tz, hour, farm: fp, member: farm ? farm.member : '', jobs: jobs !== false, chat: chat !== false,
      lastSent: existing ? existing.lastSent : '', lastStatus: existing ? existing.lastStatus || 0 : 0, fails: 0,
      inbox: existing && existing.inbox ? existing.inbox : [] });
    return true;
  }
  async dropSub(id, sub) {
    await this.ctx.storage.delete(id);
    if (sub && sub.farm) await this.tagSub(id, sub.farm, '');
    const count = (await this.ctx.storage.get('subCount')) || 1;
    await this.ctx.storage.put('subCount', Math.max(0, count - 1));
  }
  async removeSub(endpoint) {
    const id = 'sub:' + await hash(endpoint);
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
      sub.inbox = (sub.inbox || []).filter((m) => m.kind !== 'chat' && m.kind !== 'job');
      await this.ctx.storage.put(id, sub);
    }
    await this.setFarmSubs(fp, keep);
  }
  // Reminder dates worked out for each member of a farm (by any phone on the farm, with that member's own
  // notification settings), so a phone gets its reminders even when the app has not been opened lately.
  async setFarmDates(fp, byMember) {
    for (const id of await this.farmSubs(fp)) {
      const sub = await this.ctx.storage.get(id);
      if (!sub || !byMember[sub.member]) continue;
      sub.dates = byMember[sub.member];
      await this.ctx.storage.put(id, sub);
    }
  }

  // Send one empty push. Returns the provider's HTTP status.
  async push(endpoint) {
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
  // Push to one phone and keep its record up to date. Returns true when the push service took it.
  async pushSub(id, sub) {
    let status = 0;
    try { status = await this.push(sub.endpoint); } catch (e) { console.log('push failed:', e && e.message); }
    sub.lastStatus = status;
    if (GIVE_UP_STATUS.includes(status) || (!(status >= 200 && status < 300) && (sub.fails || 0) + 1 >= MAX_FAILS)) {
      await this.dropSub(id, sub);
      return false;
    }
    sub.fails = status >= 200 && status < 300 ? 0 : (sub.fails || 0) + 1;
    await this.ctx.storage.put(id, sub);
    return status >= 200 && status < 300;
  }

  // Each push is an empty "wake up". The phone then asks /inbox what it was for:
  // the daily reminder, a test, or new jobs from another phone on the farm.
  addToInbox(sub, msg) {
    const box = sub.inbox || [];
    if (msg.kind === 'daily' && box.some((m) => m.kind === 'daily' && m.date === msg.date)) return;   // one per day
    // Keep the newest 20, but never let chat push out a daily reminder that has not been read
    let next = box.concat([msg]);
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
    await this.ctx.storage.put(id, sub);
    return msgs;
  }
  // Tell the other phones on a farm about new jobs, or a chat message (kind 'chat').
  // Only phones of current members get them; each phone's own on/off choice for that kind is respected.
  async notifyFarm(fp, items, exceptEndpoint, kind, members) {
    if (!fp || !items.length) return 0;
    const optIn = kind === 'chat' ? 'chat' : 'jobs';
    let sent = 0;
    for (const id of await this.farmSubs(fp)) {
      const sub = await this.ctx.storage.get(id);
      if (!sub || sub.farm !== fp) continue;
      if (members && !members.includes(sub.member)) continue;
      if (sub[optIn] === false || sub.endpoint === exceptEndpoint) continue;
      items.forEach((j) => this.addToInbox(sub, kind === 'chat' ? { kind: 'chat', text: j.text, by: j.by } : { kind: 'job', text: j.text, by: j.by, due: j.due, who: j.who }));
      if (await this.pushSub(id, sub)) sent++;
    }
    return sent;
  }
  async test(endpoint) {
    const id = 'sub:' + await hash(endpoint);
    const sub = await this.ctx.storage.get(id);
    if (!sub) return 404;
    this.addToInbox(sub, { kind: 'test' });
    await this.pushSub(id, sub);
    return sub.lastStatus;
  }

  // What the service has on file for one phone, so the app can show whether reminders are set up right.
  async info(endpoint) {
    const sub = await this.ctx.storage.get('sub:' + await hash(endpoint));
    const lastCheck = (await this.ctx.storage.get('lastCheck')) || 0;
    if (!sub) return { found: false, lastCheck };
    const now = localNow(sub.tz);
    const upcoming = sub.dates.filter((d) => d >= now.date);
    return {
      found: true, lastCheck, tz: sub.tz, hour: sub.hour, today: now.date, hourNow: now.hour,
      count: upcoming.length, next: upcoming[0] || '', dueToday: upcoming[0] === now.date,
      sentToday: sub.lastSent === now.date, lastStatus: sub.lastStatus || 0, fails: sub.fails || 0, onFarm: !!sub.farm
    };
  }

  // Runs every hour.
  async sendDue() {
    await this.ctx.storage.put('lastCheck', Date.now());
    const all = await this.ctx.storage.list({ prefix: 'sub:' });
    await this.ctx.storage.put('subCount', all.size);
    let sent = 0;
    for (const [id, sub] of all) {
      const now = localNow(sub.tz);
      if (now.hour < sub.hour || sub.lastSent === now.date || !sub.dates.includes(now.date)) continue;
      this.addToInbox(sub, { kind: 'daily', date: now.date });
      if (await this.pushSub(id, sub)) {
        sub.lastSent = now.date;
        sub.dates = sub.dates.filter((d) => d >= now.date);
        await this.ctx.storage.put(id, sub);
        sent++;
      }
    }
    return sent;
  }
}

/* ---------- sharing between phones (one object per farm) ---------- */
// Phones that know the same share code keep one combined set of records here.
// For each record the newest change wins, and a deleted record is remembered as
// deleted so it does not come back from another phone.
const MAX_RECORDS = 20000;
const MAX_RECORD_BYTES = 16000;    // one record (a herd vaccination with many reminders and doses is the biggest)
const MAX_LOGO_CHARS = 120000;    // a farm logo, about 88 KB as a picture (fits one stored value)
const MAX_BODY_BYTES = 8000000;    // one request
function cleanRecord(r) {
  if (!r || typeof r !== 'object' || Array.isArray(r)) return null;
  if (typeof r.id !== 'string' || !/^[a-z0-9]{4,40}$/i.test(r.id)) return null;
  if (typeof r.updated !== 'number' || !isFinite(r.updated)) return null;
  if (JSON.stringify(r).length > MAX_RECORD_BYTES) return null;
  // A stamp far in the future would lock the record against every later change: use the server's time instead.
  if (r.updated > Date.now() + 86400000) r.updated = Date.now();
  return r;
}
// Random codes from letters and numbers that are easy to read aloud (no 0/O, 1/I).
const CODE_ABC = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function randomCode(n) {
  const bytes = crypto.getRandomValues(new Uint8Array(n));
  let out = '';
  for (let i = 0; i < n; i++) out += CODE_ABC[bytes[i] % 32];
  return out;
}
function randomToken() { return b64url(crypto.getRandomValues(new Uint8Array(32))); }
function cleanName(v, max) { return String(v || '').replace(/\s+/g, ' ').trim().slice(0, max); }
// Free plan: 1 phone and 3 sows. The limits only apply when the LIMITS setting is "on" (App Store version).
const FREE_PHONES = 1;
const BACKUP_DAYS = 30;     // daily farm backups kept
const BACKUP_PART = 50;     // records per stored piece
const CHAT_KEEP = 500;      // farm chat messages kept (oldest drop off)
const FREE_SOWS = 3;

// One of these per farm. It holds the farm's records, its members, and who may get in.
// Each phone that joins gets its own secret token; removing a member makes their token useless.
export class Farm extends DurableObject {
  async meta() { return this.ctx.storage.get('meta'); }
  async members() { return (await this.ctx.storage.get('members')) || []; }
  async putMembers(list) { await this.ctx.storage.put('members', list); }
  async addMember(list, name, role) {
    const token = randomToken();
    const m = { id: randomCode(8), name: cleanName(name, 40) || 'Someone', role, tokenHash: await hash('tok:' + token), joined: Date.now(), lastSeen: Date.now() };
    list.push(m);
    await this.putMembers(list);
    return { member: m, token };
  }
  async auth(token) {
    if (typeof token !== 'string' || token.length < 20) return null;
    const h = await hash('tok:' + token);
    const list = await this.members();
    const m = list.find((x) => x.tokenHash === h);
    if (!m) return null;
    if (Date.now() - (m.lastSeen || 0) > 3600000) { m.lastSeen = Date.now(); await this.putMembers(list); }
    return m;
  }
  // What a member sees about the farm. Only the owner sees the invite code.
  async info(me, enforce) {
    const meta = await this.meta();
    const list = await this.members();
    return {
      farmId: meta.farmId, name: meta.name, plan: meta.plan || 'free', enforce: !!enforce,
      limits: { phones: FREE_PHONES, sows: FREE_SOWS },
      memberId: me.id, role: me.role,
      invite: me.role === 'owner' ? meta.invite : '',
      logoAt: meta.logoAt || 0,
      members: list.map((m) => ({ id: m.id, name: m.name, role: m.role, lastSeen: m.lastSeen, joined: m.joined }))
    };
  }
  async setup(farmId, farmName, ownerName, plan, invite, recoveryHash) {
    if (await this.meta()) return { error: 'exists' };
    await this.ctx.storage.put('meta', { farmId, created: Date.now(), ver: 1, name: cleanName(farmName, 60) || 'My farm', plan, invite, recoveryHash, legacyOpen: false });
    const { member, token } = await this.addMember([], ownerName, 'owner');
    return { token, memberId: member.id };
  }
  async join(name, enforce) {
    const meta = await this.meta();
    if (!meta) return { error: 'no farm' };
    const list = await this.members();
    if (enforce && (meta.plan || 'free') === 'free' && list.length >= FREE_PHONES) return { error: 'upgrade' };
    if (!list.length) return { error: 'no farm' };   // a farm everyone left is gone; an old invite never makes a new owner
    const { member, token } = await this.addMember(list, name, 'member');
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
  async recover(recoveryHash, name) {
    const meta = await this.meta();
    if (!meta || meta.recoveryHash !== recoveryHash) return { error: 'bad recovery' };
    // The recovery code is the owner's: the old owner phone is replaced (it is usually the lost phone)
    const list = (await this.members()).filter((m) => m.role !== 'owner');
    const { member, token } = await this.addMember(list, name, 'owner');
    return { token, memberId: member.id };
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
      meta.legacyOpen = false;
      out.removed = [target];
    } else if (action === 'makeOwner') {
      const t = list.find((m) => m.id === target);
      if (!t) return { error: 'no member' };
      list.forEach((m) => { m.role = m.id === target ? 'owner' : 'member'; });
      await this.putMembers(list);
    } else if (action === 'newInvite') {
      out.oldInvite = meta.invite;
      meta.invite = randomCode(8);
      out.invite = meta.invite;
      meta.legacyOpen = false;
    } else if (action === 'rename') {
      meta.name = cleanName(value, 60) || meta.name;
    } else if (action === 'delete') {
      out.invite = meta.invite; out.recoveryHash = meta.recoveryHash; out.deleted = true;
      out.legacy = meta.legacyOpen !== false;
      await this.ctx.storage.deleteAll();
      return out;
    } else return { error: 'bad action' };
    await this.ctx.storage.put('meta', meta);
    return out;
  }
  // Farm chat. Stored apart from the farm's records, keyed by time so new messages are easy to find.
  async memberIds() { return (await this.members()).map((m) => m.id); }
  async chatSend(token, text, clientId) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    // No more than 20 messages a minute from one person
    this.chatRate = this.chatRate || {};
    const minute = Math.floor(Date.now() / 60000), r = this.chatRate[me.id];
    if (r && r.minute === minute && r.n >= 20) return { error: 'slow down' };
    this.chatRate[me.id] = r && r.minute === minute ? { minute, n: r.n + 1 } : { minute, n: 1 };
    const body = String(text || '').replace(/\r/g, '').trim().slice(0, 1000);
    if (!body) return { error: 'empty' };
    const id = /^[a-z0-9]{4,40}$/i.test(String(clientId || '')) ? String(clientId) : randomCode(12).toLowerCase();
    const already = await this.ctx.storage.get('cid:' + id);
    if (already) return { msg: already };                    // sent twice (no signal the first time): keep one, notify once
    const msg = { id, at: Date.now(), by: me.name, byId: me.id, text: body };
    const k = 'c:' + String(msg.at).padStart(15, '0') + ':' + id;
    await this.ctx.storage.put(k, msg);
    await this.ctx.storage.put('cid:' + id, msg);
    const all = await this.ctx.storage.list({ prefix: 'c:' });
    if (all.size > CHAT_KEEP) {
      for (const [old, m] of [...all.entries()].slice(0, all.size - CHAT_KEEP)) {
        await this.ctx.storage.delete(old);
        await this.ctx.storage.delete('cid:' + m.id);
      }
    }
    return { msg, fresh: true };
  }
  async chatSince(token, since) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    const start = 'c:' + String(Math.max(0, Number(since) || 0) + 1).padStart(15, '0');
    const list = await this.ctx.storage.list({ prefix: 'c:', start });
    return { messages: [...list.values()] };
  }
  async leave(token) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    let list = await this.members();
    if (me.role === 'owner' && list.length > 1) return { error: 'owner must hand over' };
    list = list.filter((m) => m.id !== me.id);
    if (!list.length) {
      // The last person left: nobody can get back in, so the farm's records, chat and backups are deleted.
      const meta = await this.meta();
      await this.ctx.storage.deleteAll();
      return { ok: true, empty: true, invite: meta.invite, recoveryHash: meta.recoveryHash, memberId: me.id };
    }
    await this.putMembers(list);
    await this.ctx.storage.delete('rem:' + me.id);
    return { ok: true, empty: false, memberId: me.id };
  }
  // records: everything the phone has (or null if it has nothing new). ver: the version the phone last saw.
  // token: this phone's farm token. Old app versions send no token and are let in only while legacyOpen.
  async sync(token, records, ver, enforce) {
    const meta = await this.meta();
    if (!meta) return { error: 'no farm' };
    if (!token) return { error: 'closed' };   // every phone has its own farm token now
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    const farm = await this.info(me, enforce);
    if (!records && ver === meta.ver) return { same: true, ver: meta.ver, farm };
    const all = await this.ctx.storage.list({ prefix: 'r:' });
    const changed = {};
    const newJobs = [];
    let count = all.size;
    // Free plan (when limits are on): records for more than 3 sows are not taken
    const limitSows = enforce && (meta.plan || 'free') === 'free';
    const sowOf = (r) => (r.deleted ? '' : r.kind === 'sow' ? r.name : !r.kind || r.kind === 'svacc' || r.kind === 'sale' ? r.sow : '');
    const names = new Set();
    if (limitSows) for (const r of all.values()) { const n = sowOf(r); if (n) names.add(String(n).toLowerCase().trim()); }
    let limited = false;
    for (const raw of records || []) {
      const r = cleanRecord(raw);
      if (!r) continue;
      const have = all.get('r:' + r.id);
      if (have && have.updated >= r.updated) continue;
      if (limitSows) {
        const n = String(sowOf(r) || '').toLowerCase().trim();
        if (n && !names.has(n)) {
          if (names.size >= FREE_SOWS) { limited = true; continue; }
          names.add(n);
        }
      }
      if (!have && count >= MAX_RECORDS) continue;
      if (!have) count++;
      // A job nobody has seen before, added in the last 3 days (not an old one from a phone that just joined)
      if (!have && r.kind === 'job' && !r.deleted && typeof r.text === 'string' && Date.now() - (Number(r.created) || 0) < 3 * 86400000) {
        newJobs.push({ text: r.text.slice(0, 200), by: String(r.by || '').slice(0, 40), due: String(r.due || '').slice(0, 10), who: String(r.who || '').slice(0, 40) });
      }
      changed['r:' + r.id] = r;
      all.set('r:' + r.id, r);
    }
    const keys = Object.keys(changed);
    for (let i = 0; i < keys.length; i += 100) {
      const batch = {};
      keys.slice(i, i + 100).forEach((k) => { batch[k] = changed[k]; });
      await this.ctx.storage.put(batch);
    }
    if (keys.length) { meta.ver++; await this.ctx.storage.put('meta', meta); }
    await this.dailyBackup(meta, all);
    return { ver: meta.ver, records: [...all.values()], newJobs, farm, limited, members: farm.members.map((m) => m.id) };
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
    return me ? { memberId: me.id } : { error: 'not member' };
  }
  // Reminders for each member, worked out by a phone on the farm with that member's own settings.
  // lists: { memberId: [{ date, title, body, open }] }. Returns the dates for each member.
  async setReminders(token, lists) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    const ids = await this.memberIds();
    const dates = {};
    for (const id of ids) {
      const items = Array.isArray(lists && lists[id]) ? lists[id] : null;
      if (!items) continue;
      const clean = items.filter((x) => x && /^\d{4}-\d{2}-\d{2}$/.test(String(x.date))).slice(0, 400).map((x) => ({
        date: String(x.date), title: String(x.title || '').slice(0, 200), body: String(x.body || '').slice(0, 400), open: x.open === 'report' ? 'report' : undefined
      }));
      await this.ctx.storage.put('rem:' + id, { at: Date.now(), items: clean });
      dates[id] = [...new Set(clean.map((x) => x.date))].sort().slice(0, MAX_DATES);
    }
    return { dates };
  }
  // A member's reminders for some days (the phone asks when a daily reminder arrives)
  async remindersFor(token, days) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    const r = (await this.ctx.storage.get('rem:' + me.id)) || { items: [] };
    return { items: r.items.filter((x) => days.includes(x.date)) };
  }
  // Once a day, keep a copy of the farm's records, in pieces small enough to store; keep 30 days.
  async dailyBackup(meta, all) {
    const day = new Date().toISOString().slice(0, 10);
    if (meta.backupDay === day) return;
    const live = [...all.values()].filter((r) => !r.deleted);
    const parts = Math.ceil(live.length / BACKUP_PART);
    for (let i = 0; i < parts; i++) await this.ctx.storage.put('bk:' + day + ':' + i, live.slice(i * BACKUP_PART, (i + 1) * BACKUP_PART));
    await this.ctx.storage.put('bkday:' + day, { count: live.length, parts });
    meta.backupDay = day;
    await this.ctx.storage.put('meta', meta);
    const days = [...(await this.ctx.storage.list({ prefix: 'bkday:' })).keys()].map((k) => k.slice(6)).sort();
    for (const old of days.slice(0, Math.max(0, days.length - BACKUP_DAYS))) {
      const info = await this.ctx.storage.get('bkday:' + old);
      for (let i = 0; i < ((info && info.parts) || 0); i++) await this.ctx.storage.delete('bk:' + old + ':' + i);
      await this.ctx.storage.delete('bkday:' + old);
    }
  }
  async backupList(token) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    if (me.role !== 'owner') return { error: 'owner only' };
    const list = await this.ctx.storage.list({ prefix: 'bkday:' });
    return { days: [...list.entries()].map(([k, v]) => ({ date: k.slice(6), count: v.count })).sort((a, b) => (a.date < b.date ? 1 : -1)) };
  }
  async backupGet(token, day) {
    const me = await this.auth(token);
    if (!me) return { error: 'not member' };
    if (me.role !== 'owner') return { error: 'owner only' };
    const info = await this.ctx.storage.get('bkday:' + day);
    if (!info) return { error: 'no backup' };
    let records = [];
    for (let i = 0; i < info.parts; i++) records = records.concat((await this.ctx.storage.get('bk:' + day + ':' + i)) || []);
    return { records };
  }
  // Before farm accounts: create an empty shared space for a share code
  async create() {
    if (!(await this.meta())) await this.ctx.storage.put('meta', { created: Date.now(), ver: 1 });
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
const tries = new Map();
function tooMany(request) {
  const ip = request.headers.get('CF-Connecting-IP') || 'local';
  const slot = Math.floor(Date.now() / 600000);
  const t = tries.get(ip);
  if (!t || t.slot !== slot) { tries.set(ip, { slot, n: 1 }); if (tries.size > 5000) tries.clear(); return false; }
  t.n++;
  return t.n > 20;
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
      try { body = await request.json(); } catch (e) { return reply(request, { error: 'bad request' }, 400); }
      if (!body || typeof body !== 'object') return reply(request, { error: 'bad request' }, 400);
      if (url.pathname === '/share/create' || url.pathname === '/share/sync') {
        const code = shareCode(body && body.code);
        if (!code) return reply(request, { error: 'bad code' }, 400);
        // Old-style shared spaces (no farm token) are closed; phones move onto farm accounts with /farm/upgrade.
        return reply(request, { error: 'use farm accounts' }, 410);
      }
      // ---- Farm accounts ----
      if (url.pathname.startsWith('/farm/')) {
        const enforce = env.LIMITS === 'on';
        const farmOf = (id) => env.FARM.get(env.FARM.idFromName('farm:' + id));
        const action = url.pathname.slice(6);
        const name = cleanName(body.name, 40);
        if (['create', 'join', 'recover', 'upgrade'].includes(action) && tooMany(request)) return reply(request, { error: 'too many tries' }, 429);
        if (action === 'create') {
          const farmId = randomCode(12), invite = randomCode(8), recovery = randomCode(16);
          const rh = await hash('rec:' + recovery);
          const out = await farmOf(farmId).setup(farmId, body.farmName, name, 'free', invite, rh);
          if (out.error) return reply(request, out, 409);
          await store.setIndex('inv:' + invite, farmId);
          await store.setIndex('rec:' + rh, farmId);
          return reply(request, { ok: true, farmId, invite, recovery, ...out });
        }
        if (action === 'join') {
          const code = inviteCode(body.invite);
          const farmId = code ? await store.getIndex('inv:' + code) : null;
          if (!farmId) return reply(request, { error: 'bad invite' }, 404);
          const out = await farmOf(farmId).join(name, enforce);
          return out.error ? reply(request, out, out.error === 'upgrade' ? 402 : 404) : reply(request, { ok: true, farmId, ...out });
        }
        if (action === 'recover') {
          const code = recoveryCode(body.recovery);
          const rh = code ? await hash('rec:' + code) : '';
          const farmId = rh ? await store.getIndex('rec:' + rh) : null;
          if (!farmId) return reply(request, { error: 'bad recovery' }, 404);
          const out = await farmOf(farmId).recover(rh, name);
          return out.error ? reply(request, out, 404) : reply(request, { ok: true, farmId, ...out });
        }
        if (action === 'upgrade') {
          const code = shareCode(body.code);
          if (!code) return reply(request, { error: 'bad code' }, 400);
          const out = await farmOf(code).upgrade(code, name);
          if (out.error) return reply(request, out, 404);
          await store.setIndex('inv:' + out.invite, code);
          delete out.invite;
          return reply(request, { ok: true, farmId: code, ...out });
        }
        const farmId = shareCode(body.farmId);
        if (!farmId) return reply(request, { error: 'bad farm' }, 400);
        const farm = farmOf(farmId);
        if (action === 'sync') {
          const records = Array.isArray(body.records) ? body.records.slice(0, MAX_RECORDS) : null;
          const out = await farm.sync(String(body.token || ''), records, Number(body.ver) || 0, enforce);
          if (out.error) return reply(request, out, out.error === 'not member' ? 403 : 404);
          await jobNotices(out, farmId, body);
          return reply(request, { ok: true, ...out });
        }
        if (action === 'reminders') {
          const out = await farm.setReminders(String(body.token || ''), body.lists && typeof body.lists === 'object' ? body.lists : {});
          if (out.error) return reply(request, out, 403);
          await later(store.setFarmDates(await hash('farm:' + farmId), out.dates));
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
          const fp = await hash('farm:' + farmId);
          if (out.removed) await store.clearFarm(fp, out.removed);
          if (out.deleted) {
            await store.delIndex('inv:' + out.invite);
            if (out.recoveryHash) await store.delIndex('rec:' + out.recoveryHash);
            await store.clearFarm(fp, null);
          }
          return reply(request, { ok: true, deleted: !!out.deleted });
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
          const out = await farm.backupGet(String(body.token || ''), day);
          return out.error ? reply(request, out, 404) : reply(request, { ok: true, ...out });
        }
        if (action === 'chat') {
          const out = body.text != null
            ? await farm.chatSend(String(body.token || ''), body.text, body.id)
            : await farm.chatSince(String(body.token || ''), body.since);
          if (out.error) return reply(request, out, out.error === 'not member' ? 403 : 400);
          if (out.msg && out.fresh) {
            const fp = await hash('farm:' + farmId);
            const from = typeof body.endpoint === 'string' ? body.endpoint : '';
            const members = await farm.memberIds();
            await later(store.notifyFarm(fp, [{ text: out.msg.text.slice(0, 200), by: out.msg.by }], from, 'chat', members));
          }
          delete out.fresh;
          return reply(request, { ok: true, ...out });
        }
        if (action === 'leave') {
          const out = await farm.leave(String(body.token || ''));
          if (out.error) return reply(request, out, 403);
          const fp = await hash('farm:' + farmId);
          if (out.empty) {
            if (out.invite) await store.delIndex('inv:' + out.invite);
            if (out.recoveryHash) await store.delIndex('rec:' + out.recoveryHash);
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
          if (who.memberId) farmTag = { fp: await hash('farm:' + farmCode), member: who.memberId };
        }
        const ok = await store.saveSub(endpoint, dates, tz, hour, farmTag, body.jobs !== false, body.chat !== false);
        return ok ? reply(request, { ok: true, dates: dates.length }) : reply(request, { error: 'full' }, 429);
      }
      if (url.pathname === '/test') {
        const status = await store.test(endpoint);
        return reply(request, { ok: status >= 200 && status < 300, status });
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
