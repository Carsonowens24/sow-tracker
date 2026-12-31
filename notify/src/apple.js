// Checks App Store purchase records. Apple signs each one (a "JWS": three dot-separated parts) with a
// certificate chain that ends at Apple Root CA - G3. We check every signature in that chain ourselves,
// so no Apple key or account details are needed to tell a real purchase from a made-up one.

// Apple Root CA - G3 (from https://www.apple.com/certificateauthority/), SHA-256 fingerprint
// 63:34:3A:BF:B8:9A:6A:03:EB:B5:7E:9B:3F:5F:A7:BE:7C:4F:5C:75:6F:30:17:B3:A8:C4:88:C3:65:3E:91:79
export const APPLE_ROOT_G3 = 'MIICQzCCAcmgAwIBAgIILcX8iNLFS5UwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwSQXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcNMTQwNDMwMTgxOTA2WhcNMzkwNDMwMTgxOTA2WjBnMRswGQYDVQQDDBJBcHBsZSBSb290IENBIC0gRzMxJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9yaXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzB2MBAGByqGSM49AgEGBSuBBAAiA2IABJjpLz1AcqTtkyJygRMc3RCV8cWjTnHcFBbZDuWmBSp3ZHtfTjjTuxxEtX/1H7YyYl3J6YRbTzBPEVoA/VhYDKX1DyxNB0cTddqXl5dvMVztK517IDvYuVTZXpmkOlEKMaNCMEAwHQYDVR0OBBYEFLuw3qFYM4iapIqZ3r6966/ayySrMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMDA2gAMGUCMQCD6cHEFl4aXTQY2e3v9GwOAEZLuN+yRhHFD/3meoyhpmvOwgPUnPWTxnS4at+qIxUCMG1mihDK1A3UT82NQz60imOlM27jbdoXt2QfyFMm+YhidDkLF1vLUagM6BgD56KyKA==';

const OID = {
  p256: [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
  p384: [0x2b, 0x81, 0x04, 0x00, 0x22],
  ecdsaSha256: [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
  ecdsaSha384: [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03],
  leafMarker: [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x0b, 0x01],      // 1.2.840.113635.100.6.11.1
  intermediateMarker: [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x02, 0x01] // 1.2.840.113635.100.6.2.1
};

function b64(text) { return Uint8Array.from(atob(text), (c) => c.charCodeAt(0)); }
function b64url(text) { return b64(text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4)); }
function same(a, b) { if (a.length !== b.length) return false; for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false; return true; }
function has(bytes, pat) {
  outer: for (let i = 0; i + pat.length <= bytes.length; i++) { for (let j = 0; j < pat.length; j++) if (bytes[i + j] !== pat[j]) continue outer; return true; }
  return false;
}

// One DER element at pos: its tag, where its content starts and where it ends
function el(buf, pos) {
  if (pos + 2 > buf.length) throw new Error('bad der');
  const tag = buf[pos];
  let len = buf[pos + 1], start = pos + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4) throw new Error('bad der');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[start + i];
    start += n;
  }
  const end = start + len;
  if (end > buf.length) throw new Error('bad der');
  return { tag, pos, start, end };
}
function kids(buf, e) { const out = []; let p = e.start; while (p < e.end) { const k = el(buf, p); out.push(k); p = k.end; } return out; }
function derTime(buf, e) {
  const s = new TextDecoder().decode(buf.slice(e.start, e.end));
  const m = e.tag === 0x17 ? /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(s) : /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(s);
  if (!m) throw new Error('bad time');
  let y = +m[1]; if (e.tag === 0x17) y += y < 50 ? 2000 : 1900;
  return Date.UTC(y, +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
}

function parseCert(der) {
  const cert = el(der, 0), [tbs, alg, sig] = kids(der, cert);
  const t = kids(der, tbs);
  let i = t[0].tag === 0xa0 ? 1 : 0;          // version
  i += 2;                                      // serial, signature algorithm
  i += 1;                                      // issuer
  const validity = kids(der, t[i++]);
  i += 1;                                      // subject
  const spki = t[i];
  const spkiBytes = der.slice(spki.pos, spki.end);
  const curve = has(spkiBytes, OID.p384) ? 'P-384' : has(spkiBytes, OID.p256) ? 'P-256' : '';
  const algBytes = der.slice(alg.start, alg.end);
  const hash = has(algBytes, OID.ecdsaSha384) ? 'SHA-384' : has(algBytes, OID.ecdsaSha256) ? 'SHA-256' : '';
  // signature: BIT STRING (0 unused bits) holding SEQUENCE { INTEGER r, INTEGER s }
  const sigSeq = el(der, sig.start + 1), [r, s] = kids(der, sigSeq);
  return {
    tbs: der.slice(tbs.pos, tbs.end), spki: spkiBytes, curve, hash,
    r: der.slice(r.start, r.end), s: der.slice(s.start, s.end),
    notBefore: derTime(der, validity[0]), notAfter: derTime(der, validity[1]),
    exts: der.slice(tbs.start, tbs.end)
  };
}
function rawSig(r, s, size) {
  const out = new Uint8Array(size * 2);
  const put = (v, at) => { while (v.length > size && v[0] === 0) v = v.slice(1); if (v.length > size) throw new Error('bad sig'); out.set(v, at + size - v.length); };
  put(r, 0); put(s, size);
  return out;
}
async function key(cert) {
  if (!cert.curve) throw new Error('bad key');
  return crypto.subtle.importKey('spki', cert.spki, { name: 'ECDSA', namedCurve: cert.curve }, false, ['verify']);
}
async function signedBy(child, parent) {
  if (!child.hash) throw new Error('bad algorithm');
  const size = parent.curve === 'P-384' ? 48 : 32;
  return crypto.subtle.verify({ name: 'ECDSA', hash: child.hash }, await key(parent), rawSig(child.r, child.s, size), child.tbs);
}

// Returns the signed content, or throws when anything about it is not right.
// rootB64 is only for tests; real use always checks against Apple's root.
export async function verifyAppleJWS(jws, rootB64 = APPLE_ROOT_G3) {
  if (typeof jws !== 'string' || jws.length > 60000) throw new Error('bad jws');
  const parts = jws.split('.');
  if (parts.length !== 3) throw new Error('bad jws');
  const header = JSON.parse(new TextDecoder().decode(b64url(parts[0])));
  if (header.alg !== 'ES256' || !Array.isArray(header.x5c) || header.x5c.length !== 3) throw new Error('bad header');
  const ders = header.x5c.map((c) => b64(String(c)));
  if (!same(ders[2], b64(rootB64))) throw new Error('not apple');
  const [leaf, mid, root] = ders.map(parseCert);
  if (!has(leaf.exts, OID.leafMarker) || !has(mid.exts, OID.intermediateMarker)) throw new Error('not apple');
  const payload = JSON.parse(new TextDecoder().decode(b64url(parts[1])));
  const when = Number(payload.signedDate) || Date.now();
  for (const c of [leaf, mid, root]) if (when < c.notBefore || when > c.notAfter) throw new Error('expired');
  if (!(await signedBy(mid, root)) || !(await signedBy(leaf, mid))) throw new Error('bad chain');
  if (leaf.curve !== 'P-256') throw new Error('bad key');
  const ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, await key(leaf), b64url(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1]));
  if (!ok) throw new Error('bad signature');
  return payload;
}

// The appAccountToken a farm's purchases carry, so a purchase counts for that farm only (same on the phone)
export async function farmAccountToken(farmId) {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('sowtracker-farm:' + farmId))).slice(0, 16);
  h[6] = (h[6] & 0x0f) | 0x40; h[8] = (h[8] & 0x3f) | 0x80;
  const x = Array.from(h, (b) => b.toString(16).padStart(2, '0')).join('');
  return x.slice(0, 8) + '-' + x.slice(8, 12) + '-' + x.slice(12, 16) + '-' + x.slice(16, 20) + '-' + x.slice(20);
}

/* ---------- Sign in with Apple ---------- */
// The phone gets a signed note from Apple saying who signed in. It is checked here: signed with one of Apple's
// current keys, made for this app, made just now, and made for this very request (the nonce).
const APPLE_ID = 'https://appleid.apple.com';
let idKeys = [], idKeysAt = 0;
async function appleKey(kid) {
  const find = () => idKeys.find((k) => k.kid === kid && k.kty === 'RSA');
  // Apple changes its keys now and then: asked again once a day, or when a new one turns up (at most once a minute)
  if (!idKeysAt || Date.now() - idKeysAt > 86400000 || (!find() && Date.now() - idKeysAt > 60000)) {
    const res = await fetch(APPLE_ID + '/auth/keys');
    if (!res.ok) throw new Error('apple down');
    idKeys = (await res.json()).keys || []; idKeysAt = Date.now();
  }
  return find();
}
async function sha256hex(text) {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))), (b) => b.toString(16).padStart(2, '0')).join('');
}
// Returns { sub, aud }: Apple's own id for this person (the same on all their phones), and which of our apps asked
export async function verifyAppleId(idToken, nonce, auds) {
  if (typeof idToken !== 'string' || idToken.length > 10000 || typeof nonce !== 'string' || nonce.length < 20 || nonce.length > 200) throw new Error('bad sign-in');
  const parts = idToken.split('.');
  if (parts.length !== 3) throw new Error('bad sign-in');
  const read = (p) => JSON.parse(new TextDecoder().decode(b64url(p)));
  const head = read(parts[0]), body = read(parts[1]);
  if (head.alg !== 'RS256') throw new Error('bad sign-in');
  const jwk = await appleKey(String(head.kid || ''));
  if (!jwk) throw new Error('bad sign-in');
  const pub = await crypto.subtle.importKey('jwk', { kty: 'RSA', n: jwk.n, e: jwk.e }, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  if (!(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', pub, b64url(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1])))) throw new Error('bad sign-in');
  const now = Date.now() / 1000;
  if (body.iss !== APPLE_ID || typeof body.aud !== 'string' || !auds.includes(body.aud)) throw new Error('bad sign-in');
  if (!(body.exp > now) || !(body.iat > now - 900) || !(body.iat < now + 300)) throw new Error('bad sign-in');
  if (body.nonce !== await sha256hex(nonce)) throw new Error('bad sign-in');
  if (typeof body.sub !== 'string' || body.sub.length < 5) throw new Error('bad sign-in');
  return { sub: body.sub, aud: body.aud };
}
// Asks Apple's sign-in service something as this app, signed with the Sign in with Apple key (APPLE_KEY, APPLE_KEY_ID)
async function appleAsker(env, aud) {
  const enc = new TextEncoder(), out = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const pem = String(env.APPLE_KEY).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const k = await crypto.subtle.importKey('pkcs8', b64(pem), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const now = Math.floor(Date.now() / 1000);
  const text = out(enc.encode(JSON.stringify({ alg: 'ES256', kid: String(env.APPLE_KEY_ID).trim() }))) + '.' + out(enc.encode(JSON.stringify({ iss: String(env.APNS_TEAM_ID).trim(), iat: now, exp: now + 600, aud: APPLE_ID, sub: aud })));
  const secret = text + '.' + out(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k, enc.encode(text)));
  return (path, form) => fetch(APPLE_ID + path, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_id: aud, client_secret: secret, ...form }) });
}
// Is the saved key good? Apple is asked about a made-up sign-in code: with a good key it only turns down the code
// ('invalid_grant'), with a bad one it turns down this app ('invalid_client'). The answer never holds the key.
export async function checkAppleKey(env, aud) {
  if (!env.APPLE_KEY) return 'APPLE_KEY is missing';
  if (!env.APPLE_KEY_ID) return 'APPLE_KEY_ID is missing';
  if (!env.APNS_TEAM_ID) return 'APNS_TEAM_ID is missing';
  let ask;
  try { ask = await appleAsker(env, aud); } catch (e) { return 'APPLE_KEY is not a whole key'; }
  try {
    const got = await (await ask('/auth/token', { grant_type: 'authorization_code', code: 'key-check' })).json();
    return got.error === 'invalid_grant' ? 'good' : got.error === 'invalid_client' ? 'Apple said no' : 'no clear answer';
  } catch (e) { return 'no answer from Apple'; }
}
// Someone deleted their account: tell Apple to forget the sign-in too. Needs a Sign in with Apple key
// (APPLE_KEY, APPLE_KEY_ID). Gives false when that is not set up or Apple did not take it; the app then says how to do it by hand.
export async function revokeAppleId(env, aud, code, redirect) {
  if (!env.APPLE_KEY || !env.APPLE_KEY_ID || !env.APNS_TEAM_ID || !code) return false;
  try {
    const ask = await appleAsker(env, aud);
    const got = await ask('/auth/token', { grant_type: 'authorization_code', code, ...(redirect ? { redirect_uri: redirect } : {}) });
    if (!got.ok) return false;
    const t = await got.json();
    const token = t.refresh_token || t.access_token;
    if (!token) return false;
    return (await ask('/auth/revoke', { token, token_type_hint: t.refresh_token ? 'refresh_token' : 'access_token' })).ok;
  } catch (e) { return false; }
}
