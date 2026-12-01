# Dependency Audit — app
Project: /home/hatch/workspace/solana-perps/app
Offline audit (no network): lockfiles, install state, static references, specs, licenses.

## Verdict: 🟡 REVIEW

Warnings:
- 🟡 1 package(s) with no reference found (possibly unused): react-dom. Verify dynamic imports, plugins, and framework runtime use before removing anything.
- ℹ️ Workspace/monorepo markers detected (pnpm-workspace.yaml or "workspaces") — some dependencies may be declared at the workspace root; audit that root too.

## Counts
| Metric | Count |
|---|---|
| Declared packages | 16 |
| — dependencies | 8 |
| — devDependencies | 8 |
| Installed | 16 |
| Declared but not installed (blocker) | 0 |
| Referenced in code | 8 |
| Referenced in config/scripts | 7 |
| No reference found (possibly unused) | 1 |
| Duplicates (deps ∩ devDeps) | 0 |
| Risky version specs | 0 |
| License flags | 0 |
| Major-version mismatches (offline proxy) | 0 |
| Imported but not declared | 0 |
| Files scanned (source + CSS + config) | 29 |
Lockfiles: pnpm-lock.yaml (manager: pnpm, status: ok)
Version specs: 11 exact, 5 caret (^), 0 tilde (~), 0 other ranges, 0 other; 2 installed pre-1.0 (0.x) packages.
Licenses (installed): 16 permissive/other, 0 copyleft (GPL/AGPL/LGPL), 0 weak copyleft (MPL/EPL/EUPL), 0 missing, 0 UNLICENSED, 0 custom reference. Flags only — not legal advice.

## Packages
| Package | Section | Declared | Installed | License | Reference |
|---|---|---|---|---|---|
| @anchor-lang/core | dep | 1.2.2 | 1.2.2 | (MIT OR Apache-2.0) | in code |
| @pm-amm/sdk | dep | 0.2.0 | 0.2.0 | MIT | in code |
| @solana/spl-token | dep | 0.4.15 | 0.4.15 | Apache-2.0 | in code |
| @solana/web3.js | dep | 1.99.0 | 1.99.0 | MIT | in code |
| @tailwindcss/turbopack | dev | 4.3.3 | 4.3.3 | MIT | in config/scripts |
| @types/node | dev | ^20 | 20.19.43 | MIT | in config/scripts |
| @types/react | dev | ^19 | 19.3.3 | MIT | in config/scripts |
| @types/react-dom | dev | ^19 | 19.3.0 | MIT | in config/scripts |
| buffer | dep | 6.0.3 | 6.0.3 | MIT | in code |
| eslint | dev | ^9 | 9.39.5 | MIT | in config/scripts |
| eslint-config-next | dev | 16.4.6 | 16.4.6 | MIT | in config/scripts |
| next | dep | 16.4.6 | 16.4.6 | MIT | in code |
| react | dep | 19.3.0 | 19.3.0 | MIT | in code |
| react-dom | dep | 19.3.0 | 19.3.0 | MIT | ⚠️ none found |
| tailwindcss | dev | 4.3.3 | 4.3.3 | MIT | in code |
| typescript | dev | ^5 | 5.9.3 | Apache-2.0 | in config/scripts |

## Fixes
- react-dom: no direct reference found, but it is required at runtime by React/Next.js renderers even with no direct import. Keep it while the framework is present; do not remove on this signal alone.

Offline limits: this audit cannot know the latest published versions or CVEs. Pair it with `npm audit` / `pnpm audit` for vulnerabilities. Unused detection is static and can miss runtime-loaded plugins.
