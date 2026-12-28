// Used by the "iPhone app" GitHub workflow to sign the App Store build without a Mac or a test iPhone.
//   node scripts/asc-signing.mjs setup <workdir>    makes an App Store distribution certificate and profile
//   node scripts/asc-signing.mjs cleanup <workdir>  removes them again once the build is uploaded
// It talks to Apple's App Store Connect API with the key saved in the repository's secrets
// (ASC_KEY_ID, ASC_ISSUER_ID, ASC_KEY_P8). Nothing secret is printed.
import { createPrivateKey, sign } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

const BUNDLE_ID = 'com.sowtracker.app';
const API = 'https://api.appstoreconnect.apple.com/v1';
const [cmd, dir] = process.argv.slice(2);
if (!['setup', 'cleanup'].includes(cmd) || !dir) { console.error('usage: asc-signing.mjs setup|cleanup <workdir>'); process.exit(2); }
const STATE = join(dir, 'asc-state.json');

function token() {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  const head = b64({ alg: 'ES256', kid: process.env.ASC_KEY_ID, typ: 'JWT' });
  const body = b64({ iss: process.env.ASC_ISSUER_ID, iat: now, exp: now + 1000, aud: 'appstoreconnect-v1' });
  const key = createPrivateKey(process.env.ASC_KEY_P8);
  const sig = sign('sha256', Buffer.from(head + '.' + body), { key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  return head + '.' + body + '.' + sig;
}
async function api(method, path, body) {
  const res = await fetch(API + path, {
    method,
    headers: { authorization: 'Bearer ' + token(), 'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  if (!res.ok) {
    let msg = text;
    try { msg = JSON.parse(text).errors.map((e) => e.title + ': ' + e.detail).join(' | '); } catch (e) {}
    const err = new Error(method + ' ' + path.split('?')[0] + ' failed (' + res.status + '): ' + msg);
    err.status = res.status;
    throw err;
  }
  return text ? JSON.parse(text) : {};
}

async function setup() {
  // 1. A new private key and certificate request, made here and never leaving this build machine
  const keyPem = join(dir, 'dist-key.pem'), csrPem = join(dir, 'dist.csr');
  execFileSync('openssl', ['genrsa', '-out', keyPem, '2048'], { stdio: 'ignore' });
  execFileSync('openssl', ['req', '-new', '-key', keyPem, '-out', csrPem, '-subj', '/CN=Sow Tracker build/C=US'], { stdio: 'ignore' });
  const csr = readFileSync(csrPem, 'utf8');
  let cert;
  try {
    cert = await api('POST', '/certificates', { data: { type: 'certificates', attributes: { certificateType: 'DISTRIBUTION', csrContent: csr } } });
  } catch (e) {
    if (e.status === 409) {
      console.error('::error::Apple says this account already has the most distribution certificates it allows. In developer.apple.com, Certificates, revoke an old "Apple Distribution" certificate named "Sow Tracker build" and run the build again.');
    }
    throw e;
  }
  const state = { certId: cert.data.id };
  writeFileSync(STATE, JSON.stringify(state));
  writeFileSync(join(dir, 'dist.cer'), Buffer.from(cert.data.attributes.certificateContent, 'base64'));

  // 2. The app's ID, with Push Notifications turned on (needed for the farm alerts)
  const ids = await api('GET', '/bundleIds?filter[identifier]=' + encodeURIComponent(BUNDLE_ID) + '&limit=200');
  const bundle = (ids.data || []).find((b) => b.attributes.identifier === BUNDLE_ID);
  if (!bundle) throw new Error('The app ID ' + BUNDLE_ID + ' is not registered in developer.apple.com (Identifiers).');
  const caps = await api('GET', '/bundleIds/' + bundle.id + '/bundleIdCapabilities');
  if (!(caps.data || []).some((c) => c.attributes.capabilityType === 'PUSH_NOTIFICATIONS')) {
    await api('POST', '/bundleIdCapabilities', { data: { type: 'bundleIdCapabilities', attributes: { capabilityType: 'PUSH_NOTIFICATIONS' }, relationships: { bundleId: { data: { type: 'bundleIds', id: bundle.id } } } } });
    console.log('Turned on Push Notifications for the app ID.');
  }
  // ... and Sign in with Apple
  if (!(caps.data || []).some((c) => c.attributes.capabilityType === 'APPLE_ID_AUTH')) {
    await api('POST', '/bundleIdCapabilities', { data: { type: 'bundleIdCapabilities', attributes: { capabilityType: 'APPLE_ID_AUTH', settings: [{ key: 'APPLE_ID_AUTH_APP_CONSENT', options: [{ key: 'PRIMARY_APP_CONSENT' }] }] }, relationships: { bundleId: { data: { type: 'bundleIds', id: bundle.id } } } } });
    console.log('Turned on Sign in with Apple for the app ID.');
  }

  // 3. An App Store profile for this build
  const name = 'Sow Tracker build ' + (process.env.GITHUB_RUN_NUMBER || Date.now());
  const prof = await api('POST', '/profiles', { data: { type: 'profiles', attributes: { name, profileType: 'IOS_APP_STORE' }, relationships: { bundleId: { data: { type: 'bundleIds', id: bundle.id } }, certificates: { data: [{ type: 'certificates', id: cert.data.id }] } } } });
  state.profileId = prof.data.id; state.profileName = name; state.uuid = prof.data.attributes.uuid;
  writeFileSync(STATE, JSON.stringify(state));
  writeFileSync(join(dir, 'dist.mobileprovision'), Buffer.from(prof.data.attributes.profileContent, 'base64'));
  writeFileSync(join(dir, 'profile-name.txt'), name);
  writeFileSync(join(dir, 'profile-uuid.txt'), state.uuid);
  console.log('Made a distribution certificate and the App Store profile "' + name + '".');
}

async function cleanup() {
  if (!existsSync(STATE)) return;
  const state = JSON.parse(readFileSync(STATE, 'utf8'));
  // Removing these does not affect builds already sent to Apple
  if (state.profileId) await api('DELETE', '/profiles/' + state.profileId).catch((e) => console.log(e.message));
  if (state.certId) await api('DELETE', '/certificates/' + state.certId).catch((e) => console.log(e.message));
  console.log('Removed the build certificate and profile.');
}

(cmd === 'setup' ? setup() : cleanup()).catch((e) => { console.error('::error::' + e.message); process.exit(1); });
