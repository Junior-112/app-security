// probe-other-collections.mjs — scope check (QA only, read-only, masked).
// Tests whether the anonymous-outsider exposure reaches collections BEYOND the
// 3 in the repo rules — notably `authRequests` (account + GPS) and notifications.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { initializeApp } from 'firebase/app';
import { getAuth, signInAnonymously } from 'firebase/auth';
import { getFirestore, collection, getDocs, query, limit } from 'firebase/firestore';

const __dirname = dirname(fileURLToPath(import.meta.url));
const env = {};
for (const line of readFileSync(resolve(__dirname, '..', 'mcash-v3', '.env.qa'), 'utf8').split('\n')) {
  const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/); if (m) env[m[1]] = m[2].replace(/^["']|["']$/g, '');
}
const cfg = {
  apiKey: env.EXPO_PUBLIC_FIREBASE_API_KEY_QA, authDomain: env.EXPO_PUBLIC_FIREBASE_AUTH_DOMAIN_QA,
  projectId: env.EXPO_PUBLIC_FIREBASE_PROJECT_ID_QA, appId: env.EXPO_PUBLIC_FIREBASE_APP_ID_QA,
};
if (/prod/i.test(cfg.projectId || '')) { console.error('refusing prod'); process.exit(2); }

const candidates = ['authRequests', 'notifications', 'mcashNotifications', 'userNotifications', 'messages'];
const app = initializeApp(cfg); const db = getFirestore(app); const auth = getAuth(app);
const denied = (e) => e?.code === 'permission-denied' || /permission/i.test(e?.message || '');

console.log(`scope probe on ${cfg.projectId} (read-only, limit 1)\n`);
await signInAnonymously(auth);
for (const name of candidates) {
  try {
    const snap = await getDocs(query(collection(db, name), limit(1)));
    const keys = snap.docs[0] ? Object.keys(snap.docs[0].data()).join(', ') : '(empty)';
    console.log(`  \x1b[31mEXPOSED\x1b[0m  ${name.padEnd(20)} readable — ${snap.size} doc; fields: ${keys}`);
  } catch (e) {
    if (denied(e)) console.log(`  \x1b[32mblocked\x1b[0m  ${name.padEnd(20)} permission-denied`);
    else console.log(`  \x1b[33merror  \x1b[0m  ${name.padEnd(20)} ${e.code || e.message}`);
  }
}
process.exit(0);
