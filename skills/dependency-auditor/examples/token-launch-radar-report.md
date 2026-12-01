# Dependency Audit — token-launch-radar
Project: /home/hatch/workspace/makefun-token-radar
Offline audit (no network): lockfiles, install state, static references, specs, licenses.

## Verdict: 🟢 CLEAN
No blockers or warnings found by the offline checks.
- ℹ️ No lockfile and no declared dependencies — a lockfile is unnecessary until the first dependency is added.

## Counts
| Metric | Count |
|---|---|
| Declared packages | 0 |
| — dependencies | 0 |
| — devDependencies | 0 |
| Installed | 0 |
| Declared but not installed (blocker) | 0 |
| Referenced in code | 0 |
| Referenced in config/scripts | 0 |
| No reference found (possibly unused) | 0 |
| Duplicates (deps ∩ devDeps) | 0 |
| Risky version specs | 0 |
| License flags | 0 |
| Major-version mismatches (offline proxy) | 0 |
| Imported but not declared | 0 |
| Files scanned (source + CSS + config) | 4 |
Lockfiles: none (manager: npm, status: missing)
Version specs: 0 exact, 0 caret (^), 0 tilde (~), 0 other ranges, 0 other; 0 installed pre-1.0 (0.x) packages.
Licenses (installed): 0 permissive/other, 0 copyleft (GPL/AGPL/LGPL), 0 weak copyleft (MPL/EPL/EUPL), 0 missing, 0 UNLICENSED, 0 custom reference. Flags only — not legal advice.

## Fixes
- Nothing to fix from the offline checks. For vulnerabilities and latest-version checks (which need the network), run your manager's audit command (e.g. `npm audit` / `pnpm audit`).

Offline limits: this audit cannot know the latest published versions or CVEs. Pair it with `npm audit` / `pnpm audit` for vulnerabilities. Unused detection is static and can miss runtime-loaded plugins.
