// apk-exposed-collections.mjs
// One command: unzip an APK → recover its Firebase config → discover which
// Firestore collections ("databases") an anonymous outsider can read.
//
// It harvests candidate collection names FROM THE APK's JS bundle, adds the
// known mcash collections, then probes each (read-only, limit 1) and prints a
// table of which collections an anonymous outsider can read + their fields.
//
// This script answers "WHICH collections are exposed", not "how many records":
// record counts / scale are demonstrated by apk-to-firestore-poc.mjs.
//
// SAFETY: QA only (refuses prod). Read-only. Prints field NAMES, not values.
//
// APK INPUT:
//   Drop your own build into ./apks (git-ignored — not committed) and the script
//   finds it automatically, or pass --apk=/path/to/app.apk explicitly.
//
// USAGE:
//   node apk-exposed-collections.mjs                        (auto: ./apks/*.apk)
//   node apk-exposed-collections.mjs --apk=/path/to/mcash-qa.apk
//   node apk-exposed-collections.mjs --collections=extraOne,extraTwo
//   node apk-exposed-collections.mjs --allow-nonqa          (deliberate)

import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, readdirSync, readFileSync, statSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const args = Object.fromEntries(process.argv.slice(2).map((a) => {
  const [k, v] = a.replace(/^--/, '').split('='); return [k, v === undefined ? true : v];
}));

// Resolve the APK: --apk=... wins, else the single *.apk the user dropped in ./apks.
const APKS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'apks');
function discoverApk() {
  if (args.apk) return resolve(String(args.apk));
  let found = [];
  try {
    found = readdirSync(APKS_DIR)
      .filter((n) => n.toLowerCase().endsWith('.apk'))
      .map((n) => join(APKS_DIR, n))
      .map((p) => ({ p, mtime: statSync(p).mtimeMs }))
      .sort((a, b) => b.mtime - a.mtime); // newest first
  } catch { /* apks/ may not exist yet */ }
  if (found.length === 0) return null;
  const pick = found[0].p;
  if (found.length > 1) console.log(`Found ${found.length} APKs in apks/ — using the most recent.`);
  console.log(`Using APK from apks/: ${pick}`);
  return pick;
}
const APK = discoverApk();
const ALLOW_NONQA = !!args['allow-nonqa'];
const EXTRA = args.collections ? String(args.collections).split(',').map((s) => s.trim()).filter(Boolean) : [];
if (!APK || !existsSync(APK)) {
  console.error('No APK found. Drop a build into ./apks or pass --apk=/path/to/app.apk');
  console.error('Usage: node apk-exposed-collections.mjs [--apk=/path/to/app.apk]');
  process.exit(2);
}

// Known mcash collections (from source review) seeded alongside what we harvest.
const KNOWN = [
  'mcashUserPushTokensv2', 'mcashUserPushTokensv2DeviceIndex',
  'deviceLoginActivitiesv2', 'authRequests',
  'notifications', 'mcashNotifications', 'userNotifications', 'messages',
];

console.log('mcash — APK → exposed Firestore collections');
console.log('apk:', APK, `(${(statSync(APK).size / 1e6).toFixed(1)} MB)`);
console.log('\u2014'.repeat(64));

const work = mkdtempSync(join(tmpdir(), 'mcash-apk-'));
try {
  console.log(`[1] Unzipping -> ${work}`);
  execFileSync('unzip', ['-oqq', APK, '-d', work], { stdio: 'inherit' });

  // Read the JS bundle + resources as text.
  const SKIP = /\.(png|jpe?g|webp|gif|ttf|otf|woff2?|so|dex|mp[34]|ico|svg)$/i;
  const files = [];
  (function walk(d) {
    for (const n of readdirSync(d)) {
      const p = join(d, n); let st; try { st = statSync(p); } catch { continue; }
      if (st.isDirectory()) walk(p);
      else if (!SKIP.test(n) && st.size < 60e6) files.push(p);
    }
  })(work);
  let raw = '';
  for (const f of files) { try { raw += '\n' + readFileSync(f, 'latin1'); } catch { /* skip */ } }
  const blob = raw + '\n' + raw.replace(/\x00/g, '');

  // Firebase config from the bundle.
  const m1 = (re) => (blob.match(re) || [])[0] || null;
  const cap = (re) => (blob.match(re) || [])[1] || null;
  const apiKey = m1(/AIza[0-9A-Za-z_\-]{35}/);
  const projectId = cap(/([a-z0-9][a-z0-9-]*)\.firebaseapp\.com/);
  const appId = m1(/\b\d:\d+:android:[0-9a-f]+\b/);
  const cfg = { apiKey, authDomain: projectId ? `${projectId}.firebaseapp.com` : null, projectId, appId };
  console.log(`[2] Firebase config: project=${projectId || '(not found)'} apiKey=${apiKey ? apiKey.slice(0, 8) + '…' : '(none)'}`);
  if (!apiKey || !projectId || !appId) {
    console.log('    Config not fully recoverable (hardened/RASP build?). Use a non-RASP QA build.');
    process.exit(2);
  }
  if (/prod|production/i.test(projectId) && !ALLOW_NONQA) { console.error('REFUSING: looks like prod. Use QA.'); process.exit(2); }
  if (!/qa/i.test(projectId) && !ALLOW_NONQA) { console.error('REFUSING: project not clearly QA. Pass --allow-nonqa deliberately.'); process.exit(2); }

  // [3] Harvest candidate collection names FROM the bundle: versioned names
  // (…v2), camelCase identifiers that also look like collections, plus KNOWN.
  const harvested = new Set();
  for (const re of [/\b[a-z][a-zA-Z0-9]{2,38}v[0-9]{1,2}\b/g, /\b[a-z]+(?:[A-Z][a-zA-Z0-9]+){1,4}\b/g]) {
    for (const t of blob.match(re) || []) harvested.add(t);
  }
  // keep harvested names that are plausibly collections and not generic code
  const NOISE = /^(use|get|set|on|is|has|to|from|with|react|native|expo|android|default|current|error|value|props|style|color|width|height|index|data|type|name|event|handle|render|component|context|state|config|params|options|request|response|screen|module|native|animated|gesture|scroll|press|change|update|create|delete|submit)/;
  const fromApk = [...harvested].filter((t) => KNOWN.includes(t) || (/[A-Z]/.test(t) && !NOISE.test(t) && t.length <= 34));
  // final candidate list: known + extra + a bounded slice of plausible harvested
  const candidates = [...new Set([...KNOWN, ...EXTRA, ...fromApk])]
    .filter((c) => /^[a-zA-Z][a-zA-Z0-9_]*$/.test(c))
    .slice(0, 60);
  const inApk = new Set([...harvested].filter((t) => KNOWN.includes(t) || EXTRA.includes(t)));
  console.log(`[3] Probing ${candidates.length} candidate collections (read-only, limit 1)...\n`);

  const { initializeApp } = await import('firebase/app');
  const { getAuth, signInAnonymously } = await import('firebase/auth');
  const { getFirestore, collection, getDocs, query, limit } = await import('firebase/firestore');
  const denied = (e) => e?.code === 'permission-denied' || /permission/i.test(e?.message || '');

  const app = initializeApp(cfg); const db = getFirestore(app);
  await signInAnonymously(getAuth(app));

  // Only need to know whether an anonymous outsider can LIST the collection and
  // what its fields are — limit(1) answers that (it's still a `list` read).
  // Scale / record counts are the job of apk-to-firestore-poc.mjs, not this one.
  const exposed = [];
  for (const name of candidates) {
    try {
      const snap = await getDocs(query(collection(db, name), limit(1)));
      const fields = snap.docs[0] ? Object.keys(snap.docs[0].data()).join(', ') : '(collection empty)';
      exposed.push({ name, fields, apk: inApk.has(name) });
    } catch (e) { if (!denied(e)) exposed.push({ name, fields: `error: ${e.code || e.message}`, apk: inApk.has(name), err: true }); }
  }

  // Table of EXPOSED collections.
  if (!exposed.length) {
    console.log('  \x1b[32mNo probed collection was readable by an anonymous outsider.\x1b[0m');
  } else {
    const w = Math.max(10, ...exposed.map((e) => e.name.length));
    console.log(`  \x1b[1m\x1b[31mEXPOSED collections on ${projectId}\x1b[0m`);
    console.log('  ' + '┌' + '─'.repeat(w + 2) + '┬─────────┬' + '─'.repeat(42) + '┐');
    console.log('  │ ' + 'collection'.padEnd(w) + ' │ in APK? │ ' + 'document fields (names only)'.padEnd(40) + ' │');
    console.log('  ' + '├' + '─'.repeat(w + 2) + '┼─────────┼' + '─'.repeat(42) + '┤');
    for (const e of exposed) {
      const f = e.fields.length > 40 ? e.fields.slice(0, 37) + '…' : e.fields;
      console.log('  │ \x1b[31m' + e.name.padEnd(w) + '\x1b[0m │ ' + (e.apk ? '  yes  ' : '   -   ') + ' │ ' + f.padEnd(40) + ' │');
    }
    console.log('  ' + '└' + '─'.repeat(w + 2) + '┴─────────┴' + '─'.repeat(42) + '┘');
  }
  console.log(`\n  Exposed: ${exposed.filter((e) => !e.err).length}. "in APK? = yes" means the name was found inside the app bundle.`);
  console.log('  Note: harvesting is heuristic — collections not named in the bundle (e.g. build-time paths) may be missed.');
  console.log('  \x1b[2mTruth source for the real list: `firebase firestore:rules get` on the live project.\x1b[0m');
} finally {
  try { rmSync(work, { recursive: true, force: true }); } catch { /* ignore */ }
}
process.exit(0); // close the open Firestore connection so the command returns
