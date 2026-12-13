# mcash — Firestore Security PoC (QA only)

Standalone proof-of-concept scripts that demonstrate a Firestore
authorization weakness in the mcash QA environment. **Not part of the app.**

The headline PoC proves an attacker needs **only the shipped APK** (no source
repo, no secrets) to recover the Firebase config and read other users' data.

> ⚠️ **QA only.** Every script refuses a project that looks like production and
> is read-only by default. Generated reports can contain real customer PII —
> keep them in the internal security ticket, never commit them.

---

## Requirements

- Node.js 18+
- `unzip` on your `PATH` (APK-based scripts shell out to it)

## Setup (once)

```bash
cd ~/Desktop/office-project/mcash-security-poc
npm install
```

## Supply the APK (you feed this)

The `apks/` folder is **git-ignored** — it ships empty. Each tester drops in
their own build:

```bash
cp /path/to/mcash-qa.apk apks/
```

The APK-based scripts auto-discover `apks/*.apk`. If several are present they
use the **most recently added** one. Override with `--apk=` to target a
specific file (or one outside `apks/`).

---

## Running the PoCs

### 1. APK → Firebase config → Firestore read  (main PoC)

```bash
# Extract only — no network calls. Proves the config ships in the binary.
node apk-to-firestore-poc.mjs

# Live, read-only attack against QA using ONLY the APK's config.
node apk-to-firestore-poc.mjs --attack --test-number=09170000000

# Reveal one full leaked record + write a Markdown report under reports/.
node apk-to-firestore-poc.mjs --attack --show-config
```

Explicit APK path instead of auto-discovery:

```bash
node apk-to-firestore-poc.mjs --apk=/path/to/mcash-qa.apk --attack
```

### 2. APK → which collections are exposed

```bash
node apk-exposed-collections.mjs
node apk-exposed-collections.mjs --collections=extraOne,extraTwo
```

### 3. Config-from-repo PoCs (need the `mcash-v3` source checkout)

These read the QA Firebase config from `../mcash-v3/.env.qa` instead of an APK:

```bash
node qa-firestore-authz-poc.mjs --test-number=09170000000
node probe-other-collections.mjs
```

---

## Flags (APK scripts)

| Flag | Effect |
|------|--------|
| `--apk=PATH` | Use a specific APK instead of auto-discovering `apks/*.apk` |
| `--attack` | Opt in to live read-only reads (QA only) |
| `--test-number=09...` | Phone number to probe for the IDOR check |
| `--show-config` | Reveal full config values / one full leaked record + report |
| `--allow-nonqa` | Deliberately proceed when the project id isn't clearly QA |
| `--keep` | Keep the unzipped APK working directory |
| `--sample=N` | Print N masked sample records + a server-side total count |

## What is NOT committed

`.gitignore` excludes:

- `apks/*` — APK builds are supplied per tester, never pushed
- `reports/*` — generated reports may contain real customer PII
- `node_modules/`
