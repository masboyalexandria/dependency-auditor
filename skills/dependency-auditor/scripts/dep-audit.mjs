#!/usr/bin/env node
/**
 * Dependency Auditor — offline traffic-light audit for JS/TS projects.
 *
 * Node 22+, zero dependencies, NO network access (by design — this script
 * never calls the network; it reads only files inside the target project).
 *
 * Usage:
 *   node scripts/dep-audit.mjs [projectDir] [--json]
 *
 *   projectDir   Directory containing package.json (default: current dir)
 *   --json       Print machine-readable JSON evidence instead of the report
 *
 * Exit codes: 1 if blockers exist (declared deps not installed, or no
 * readable package.json), else 0.
 *
 * What it checks:
 *   a. Lockfile presence/type (missing or multiple = warning)
 *   b. Declared deps vs installed (node_modules/<pkg>/package.json)
 *   c. Unused deps: static import scan of source + config files + scripts,
 *      classified as "referenced in code" / "referenced in config/scripts"
 *      / "no reference found" (possibly unused — a question, not an order)
 *   d. Duplicates across dependencies and devDependencies
 *   e. Risky version specs ("*", "latest", git/http sources, file: paths)
 *   f. License flags from installed package.json files (copyleft, missing,
 *      UNLICENSED) — flags for a human to review, not legal advice
 *   g. Version-spec profile (exact vs ^/~ ranges) and installed-major vs
 *      declared-range-major mismatches (offline proxy for drift; it cannot
 *      know the latest published version or any CVE — pair with
 *      `npm audit` / `pnpm audit` for vulnerabilities)
 *   h. Undeclared imports: packages imported in code but not declared
 */

import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, resolve, basename } from "node:path";

const TOOL = "dependency-auditor";
const VERSION = "1.0.0";

// ---------------------------------------------------------------- args ----
const argv = process.argv.slice(2);
if (argv.includes("--help") || argv.includes("-h")) {
  console.log(
    `Usage: node scripts/dep-audit.mjs [projectDir] [--json]\n\n` +
      `Offline dependency audit (no network). Exit 1 if blockers exist, else 0.`,
  );
  process.exit(0);
}
const jsonMode = argv.includes("--json");
const dirArg = argv.find((a) => !a.startsWith("--")) ?? ".";
const root = resolve(dirArg);

// ------------------------------------------------------------- helpers ----
const SKIP_DIRS = new Set([
  "node_modules", ".next", "dist", "build", "out", ".git", "coverage",
  ".turbo", ".vercel", ".cache", "vendor", "__pycache__",
]);
const SOURCE_EXTS = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"];
const CSS_EXTS = [".css", ".scss", ".sass", ".less"];
const LOCKFILES = [
  { file: "package-lock.json", manager: "npm" },
  { file: "pnpm-lock.yaml", manager: "pnpm" },
  { file: "yarn.lock", manager: "yarn" },
  { file: "bun.lockb", manager: "bun" },
  { file: "bun.lock", manager: "bun" },
];
const INSTALL_CMD = { npm: "npm install", pnpm: "pnpm install", yarn: "yarn install", bun: "bun install" };
const REMOVE_CMD = {
  npm: (p) => `npm uninstall ${p}`,
  pnpm: (p) => `pnpm remove ${p}`,
  yarn: (p) => `yarn remove ${p}`,
  bun: (p) => `bun remove ${p}`,
};
// Well-known bin names that differ from the package name (scripts scan).
const BIN_ALIASES = { typescript: ["tsc"], "@tailwindcss/cli": ["tailwindcss"] };
// Packages frameworks load at runtime even when your code never imports them.
const FRAMEWORK_RUNTIME = {
  "react-dom": "required at runtime by React/Next.js renderers even with no direct import",
  react: "required at runtime by React frameworks even with no direct import in some setups",
};

function readJson(path) {
  try {
    return { ok: true, value: JSON.parse(readFileSync(path, "utf8")) };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

function walk(dir, out = []) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name)) walk(join(dir, e.name), out);
    } else if (e.isFile()) {
      out.push(join(dir, e.name));
    }
  }
  return out;
}

const rel = (p) => p.slice(root.length + 1).split("\\").join("/");

/** Package name from an import specifier, or null if not a bare package. */
function packageOf(spec) {
  if (!spec) return null;
  if (spec.startsWith(".") || spec.startsWith("/") || spec.startsWith("node:")) return null;
  if (spec.startsWith("@/") || spec.startsWith("~/") || spec.startsWith("#")) return null; // path aliases / subpath imports
  const parts = spec.split("/");
  if (spec.startsWith("@")) {
    if (parts.length < 2 || !parts[1]) return null;
    return `${parts[0]}/${parts[1]}`;
  }
  return parts[0];
}

const NODE_BUILTINS = new Set([
  "assert", "buffer", "child_process", "cluster", "console", "constants", "crypto",
  "dgram", "diagnostics_channel", "dns", "domain", "events", "fs", "http", "http2",
  "https", "inspector", "module", "net", "os", "path", "perf_hooks", "process",
  "punycode", "querystring", "readline", "repl", "stream", "string_decoder", "sys",
  "timers", "tls", "trace_events", "tty", "url", "util", "v8", "vm", "wasi",
  "worker_threads", "zlib",
]);

/** Extract import/require/dynamic-import specifiers from JS/TS source text. */
function specifiersFrom(text) {
  const specs = new Set();
  const patterns = [
    /(?:import|export)\s+(?:[^'";]*?\s+from\s+)?['"]([^'"]+)['"]/g, // import x from "p" / import "p" / export ... from "p"
    /import\s*\(\s*['"]([^'"]+)['"]\s*\)/g, // dynamic import("p")
    /require\s*\(\s*['"]([^'"]+)['"]\s*\)/g, // require("p")
  ];
  for (const re of patterns) {
    for (const m of text.matchAll(re)) specs.add(m[1]);
  }
  return specs;
}

/** Extract @import specifiers from CSS text (Tailwind v4 entry point, etc.). */
function cssSpecifiersFrom(text) {
  const specs = new Set();
  for (const m of text.matchAll(/@import\s+(?:url\(\s*)?['"]([^'"]+)['"]/g)) specs.add(m[1]);
  return specs;
}

function isConfigFile(name) {
  return (
    /^(next|tailwind|postcss|eslint|vite|webpack|babel|jest|vitest|rollup|svelte|astro|nuxt|remix|gatsby|prettier|stylelint)\.config\.[^.]+$/.test(name) ||
    /^\.eslintrc(\..+)?$/.test(name) ||
    /^\.babelrc(\..+)?$/.test(name) ||
    /^tsconfig(\..+)?\.json$/.test(name) ||
    name === ".prettierrc" ||
    name === "angular.json"
  );
}

function majorOf(version) {
  const m = String(version).match(/(\d+)\.(\d+)\.(\d+)/) ?? String(version).match(/(\d+)/);
  return m ? Number(m[1]) : null;
}

function specKind(spec) {
  const s = String(spec).trim();
  if (s === "*" || s === "x" || s === "X" || s === "") return "wildcard";
  if (s === "latest") return "latest";
  if (/^(git\+|git:|github:|gitlab:|bitbucket:)/.test(s)) return "git-source";
  if (/^https?:\/\//.test(s)) return "url-source";
  if (/^file:/.test(s)) return "file-path";
  if (/^link:/.test(s)) return "link-path";
  if (/^workspace:/.test(s)) return "workspace";
  if (/^npm:/.test(s)) return "npm-alias";
  if (s.startsWith("^")) return "caret";
  if (s.startsWith("~")) return "tilde";
  if (/^\d+\.\d+\.\d+/.test(s)) return "exact";
  if (/^[><=]/.test(s) || s.includes("||") || s.includes(" - ") || /\d+\.(x|X|\*)/.test(s)) return "range";
  return "other";
}

function licenseOf(pkgJson) {
  if (typeof pkgJson.license === "string" && pkgJson.license.trim()) return pkgJson.license.trim();
  if (pkgJson.license && typeof pkgJson.license.type === "string") return pkgJson.license.type;
  if (Array.isArray(pkgJson.licenses) && pkgJson.licenses.length) {
    return pkgJson.licenses.map((l) => (typeof l === "string" ? l : l.type ?? "?")).join(" OR ");
  }
  return null;
}

function licenseFlag(license) {
  if (license === null) return "missing";
  const L = license.toUpperCase();
  if (L === "UNLICENSED") return "unlicensed";
  if (L.startsWith("SEE LICENSE")) return "custom-reference";
  // Strong copyleft. Order matters: LGPL/AGPL contain "GPL".
  if (/\bAGPL\b|AGPL-/.test(L)) return "copyleft-agpl";
  if (/\bLGPL\b|LGPL-/.test(L)) return "copyleft-lgpl";
  if (/\bGPL\b|GPL-/.test(L)) return "copyleft-gpl";
  if (/\bMPL\b|MPL-|\bEPL\b|EPL-|\bEUPL\b/.test(L)) return "weak-copyleft";
  return "permissive-or-other";
}

// -------------------------------------------------------------- audit -----
const result = {
  tool: TOOL,
  version: VERSION,
  projectDir: root,
  projectName: basename(root),
  offline: true,
  verdict: null,
  blockers: [],
  warnings: [],
  counts: {},
  lockfiles: { found: [], manager: null, status: "not checked" },
  packages: [],
  findings: {
    notInstalled: [],
    possiblyUnused: [],
    duplicates: [],
    riskySpecs: [],
    licenseFlags: [],
    majorMismatches: [],
    undeclaredImports: [],
  },
  versionProfile: { exact: 0, caret: 0, tilde: 0, range: 0, other: 0, pre1: 0 },
  licenseSummary: { copyleft: 0, weakCopyleft: 0, missing: 0, unlicensed: 0, customReference: 0, ok: 0 },
  scan: { sourceFiles: 0, cssFiles: 0, configFiles: 0, codeReferences: {}, configReferences: {} },
  notes: [],
};

const pkgPath = join(root, "package.json");
if (!existsSync(pkgPath)) {
  result.verdict = "red";
  result.blockers.push(`No package.json found in ${root} — nothing to audit. Point the tool at a JS/TS project root.`);
  finish(1);
}
const pkgRead = readJson(pkgPath);
if (!pkgRead.ok) {
  result.verdict = "red";
  result.blockers.push(`package.json is not valid JSON: ${pkgRead.error}`);
  finish(1);
}
const pkg = pkgRead.value;
result.projectName = pkg.name ?? basename(root);

const deps = pkg.dependencies ?? {};
const devDeps = pkg.devDependencies ?? {};
const declared = new Map(); // name -> { spec, section }
for (const [n, s] of Object.entries(deps)) declared.set(n, { spec: s, section: "dependencies" });
for (const [n, s] of Object.entries(devDeps)) {
  if (declared.has(n)) result.findings.duplicates.push(n);
  else declared.set(n, { spec: s, section: "devDependencies" });
}
result.findings.duplicates.sort();

// (a) lockfiles -------------------------------------------------------------
const foundLocks = LOCKFILES.filter((l) => existsSync(join(root, l.file)));
result.lockfiles.found = foundLocks.map((l) => l.file);
const pmField = typeof pkg.packageManager === "string" ? pkg.packageManager.split("@")[0] : null;
result.lockfiles.manager = pmField ?? foundLocks[0]?.manager ?? "npm";
if (foundLocks.length === 0) {
  result.lockfiles.status = "missing";
  if (declared.size > 0) {
    result.warnings.push(
      `No lockfile found (${LOCKFILES.map((l) => l.file).join(", ")}) — installs are not reproducible. Run \`${INSTALL_CMD[result.lockfiles.manager]}\` and commit the lockfile.`,
    );
  } else {
    result.notes.push("No lockfile and no declared dependencies — a lockfile is unnecessary until the first dependency is added.");
  }
} else if (foundLocks.length > 1) {
  result.lockfiles.status = "multiple";
  result.warnings.push(
    `Multiple lockfiles found (${result.lockfiles.found.join(", ")}) — different tools will install different trees. Keep one (detected manager: ${result.lockfiles.manager}) and delete the rest.`,
  );
} else {
  result.lockfiles.status = "ok";
}
if (existsSync(join(root, "pnpm-workspace.yaml")) || pkg.workspaces) {
  result.notes.push("Workspace/monorepo markers detected (pnpm-workspace.yaml or \"workspaces\") — some dependencies may be declared at the workspace root; audit that root too.");
}

// scan files ---------------------------------------------------------------
const allFiles = walk(root);
const sourceFiles = allFiles.filter((f) => SOURCE_EXTS.some((e) => f.endsWith(e)) && !isConfigFile(basename(f)));
const configFiles = allFiles.filter((f) => isConfigFile(basename(f)));
const cssFiles = allFiles.filter((f) => CSS_EXTS.some((e) => f.endsWith(e)));
result.scan.sourceFiles = sourceFiles.length;
result.scan.cssFiles = cssFiles.length;
result.scan.configFiles = configFiles.length;
result.scan.configFileNames = configFiles.map(rel).sort();

const codeRefs = new Map(); // pkg -> Set(files)
const addRef = (map, name, file) => {
  if (!map.has(name)) map.set(name, new Set());
  map.get(name).add(file);
};
const importedPackages = new Set();

for (const f of sourceFiles) {
  let text;
  try { text = readFileSync(f, "utf8"); } catch { continue; }
  for (const spec of specifiersFrom(text)) {
    const name = packageOf(spec);
    if (!name) continue;
    // Builtin names (buffer, events, util, ...) are skipped only when they
    // are NOT declared: a declared "buffer" import is the npm polyfill.
    if (NODE_BUILTINS.has(name) && !declared.has(name)) continue;
    importedPackages.add(name);
    addRef(codeRefs, name, rel(f));
  }
}
for (const f of cssFiles) {
  let text;
  try { text = readFileSync(f, "utf8"); } catch { continue; }
  for (const spec of cssSpecifiersFrom(text)) {
    const name = packageOf(spec);
    if (!name) continue;
    importedPackages.add(name);
    addRef(codeRefs, name, rel(f));
  }
}

// config + scripts references ----------------------------------------------
const configRefs = new Map(); // pkg -> Set(reasons)
const addConfigRef = (name, reason) => addRef(configRefs, name, reason);

for (const f of configFiles) {
  let text;
  try { text = readFileSync(f, "utf8"); } catch { continue; }
  for (const spec of specifiersFrom(text)) {
    const name = packageOf(spec);
    if (name && !NODE_BUILTINS.has(name)) addConfigRef(name, `imported in ${rel(f)}`);
  }
  // String-literal references, e.g. turbopack loaders: ["@tailwindcss/turbopack"]
  for (const name of declared.keys()) {
    const re = new RegExp(`["'\`]${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(/[^"'\`]*)?["'\`]`);
    if (re.test(text)) addConfigRef(name, `named in ${rel(f)}`);
  }
}
const scriptsText = Object.values(pkg.scripts ?? {}).join("\n");
for (const name of declared.keys()) {
  const candidates = [name, ...(BIN_ALIASES[name] ?? [])];
  for (const c of candidates) {
    const re = new RegExp(`(^|[\\s;&|])${c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}([\\s;&|]|$)`);
    if (re.test(scriptsText)) addConfigRef(name, `invoked in package.json scripts ("${c}")`);
  }
}
// Tooling inference (documented rules, reported as config references):
const hasTsconfig = configFiles.some((f) => /^tsconfig(\..+)?\.json$/.test(basename(f)));
if (hasTsconfig) {
  if (declared.has("typescript")) addConfigRef("typescript", "compiler driven by tsconfig.json");
  for (const name of declared.keys()) {
    if (name.startsWith("@types/")) addConfigRef(name, "type-only package consumed by the TypeScript compiler (tsconfig.json present)");
  }
}

// per-package checks ---------------------------------------------------------
const nodeModulesExists = existsSync(join(root, "node_modules"));
for (const name of [...declared.keys()].sort()) {
  const { spec, section } = declared.get(name);
  const kind = specKind(spec);
  if (kind === "exact") result.versionProfile.exact++;
  else if (kind === "caret") result.versionProfile.caret++;
  else if (kind === "tilde") result.versionProfile.tilde++;
  else if (kind === "range") result.versionProfile.range++;
  else result.versionProfile.other++;

  if (["wildcard", "latest", "git-source", "url-source", "file-path", "link-path"].includes(kind)) {
    result.findings.riskySpecs.push({ name, spec, kind });
  }

  // (b) installed?
  const installedPkgPath = join(root, "node_modules", name, "package.json");
  let installedVersion = null;
  let license = null;
  let flag = null;
  if (existsSync(installedPkgPath)) {
    const r = readJson(installedPkgPath);
    if (r.ok) {
      installedVersion = r.value.version ?? null;
      license = licenseOf(r.value);
      flag = licenseFlag(license);
    }
  }
  const installed = installedVersion !== null;
  if (!installed && declared.size > 0) result.findings.notInstalled.push(name);
  if (installed && majorOf(installedVersion) === 0) result.versionProfile.pre1++;

  // (f) license summary
  if (installed) {
    if (flag?.startsWith("copyleft")) { result.licenseSummary.copyleft++; result.findings.licenseFlags.push({ name, license, flag }); }
    else if (flag === "weak-copyleft") { result.licenseSummary.weakCopyleft++; result.findings.licenseFlags.push({ name, license, flag }); }
    else if (flag === "missing") { result.licenseSummary.missing++; result.findings.licenseFlags.push({ name, license: null, flag }); }
    else if (flag === "unlicensed") { result.licenseSummary.unlicensed++; result.findings.licenseFlags.push({ name, license, flag }); }
    else if (flag === "custom-reference") { result.licenseSummary.customReference++; result.findings.licenseFlags.push({ name, license, flag }); }
    else result.licenseSummary.ok++;
  }

  // (g) major mismatch (offline proxy)
  const declaredMajor = ["exact", "caret", "tilde", "range"].includes(kind) ? majorOf(spec) : null;
  const installedMajor = installed ? majorOf(installedVersion) : null;
  const majorMismatch = declaredMajor !== null && installedMajor !== null && declaredMajor !== installedMajor;
  if (majorMismatch) result.findings.majorMismatches.push({ name, spec, installedVersion });

  // (c) reference classification
  let reference;
  let referenceDetail = [];
  if (codeRefs.has(name)) {
    reference = "code";
    referenceDetail = [...codeRefs.get(name)].sort();
  } else if (configRefs.has(name)) {
    reference = "config";
    referenceDetail = [...configRefs.get(name)].sort();
  } else {
    reference = "none";
    const entry = { name, section };
    if (FRAMEWORK_RUNTIME[name]) entry.note = FRAMEWORK_RUNTIME[name];
    result.findings.possiblyUnused.push(entry);
  }

  result.packages.push({
    name, section, declared: spec, specKind: kind,
    installed, installedVersion, license, licenseFlag: flag,
    reference, referenceDetail, majorMismatch,
  });
}

// (h) undeclared imports -----------------------------------------------------
for (const name of [...importedPackages].sort()) {
  if (!declared.has(name)) {
    result.findings.undeclaredImports.push({ name, files: [...(codeRefs.get(name) ?? [])].sort() });
  }
}

// counts + verdict -----------------------------------------------------------
result.counts = {
  declared: declared.size,
  dependencies: Object.keys(deps).length,
  devDependencies: Object.keys(devDeps).length,
  installed: result.packages.filter((p) => p.installed).length,
  notInstalled: result.findings.notInstalled.length,
  referencedInCode: result.packages.filter((p) => p.reference === "code").length,
  referencedInConfig: result.packages.filter((p) => p.reference === "config").length,
  noReferenceFound: result.packages.filter((p) => p.reference === "none").length,
  duplicates: result.findings.duplicates.length,
  riskySpecs: result.findings.riskySpecs.length,
  licenseFlags: result.findings.licenseFlags.length,
  majorMismatches: result.findings.majorMismatches.length,
  undeclaredImports: result.findings.undeclaredImports.length,
  filesScanned: sourceFiles.length + cssFiles.length + configFiles.length,
};

if (result.findings.notInstalled.length > 0) {
  result.blockers.push(
    `${result.findings.notInstalled.length} declared package(s) not installed: ${result.findings.notInstalled.join(", ")}. Fix: \`${INSTALL_CMD[result.lockfiles.manager]}\`${nodeModulesExists ? "" : " (node_modules is missing entirely)"}.`,
  );
}
if (result.findings.possiblyUnused.length > 0) {
  result.warnings.push(
    `${result.findings.possiblyUnused.length} package(s) with no reference found (possibly unused): ${result.findings.possiblyUnused.map((p) => p.name).join(", ")}. Verify dynamic imports, plugins, and framework runtime use before removing anything.`,
  );
}
if (result.findings.duplicates.length > 0) {
  result.warnings.push(`Declared in both dependencies and devDependencies: ${result.findings.duplicates.join(", ")}. Keep each in exactly one section.`);
}
if (result.findings.riskySpecs.length > 0) {
  result.warnings.push(
    `${result.findings.riskySpecs.length} risky version spec(s): ${result.findings.riskySpecs.map((r) => `${r.name}@${r.spec} (${r.kind})`).join(", ")}. Pin to a published version range so installs stay reproducible.`,
  );
}
if (result.findings.licenseFlags.length > 0) {
  result.warnings.push(
    `${result.findings.licenseFlags.length} license flag(s) to review (flags, not legal advice): ${result.findings.licenseFlags.map((l) => `${l.name} [${l.flag}${l.license ? `: ${l.license}` : ""}]`).join(", ")}.`,
  );
}
if (result.findings.majorMismatches.length > 0) {
  result.warnings.push(
    `${result.findings.majorMismatches.length} installed major version(s) differ from the declared range base: ${result.findings.majorMismatches.map((m) => `${m.name} declared ${m.spec}, installed ${m.installedVersion}`).join(", ")}. Reinstall from the lockfile or update the declared range deliberately.`,
  );
}
if (result.findings.undeclaredImports.length > 0) {
  result.warnings.push(
    `${result.findings.undeclaredImports.length} package(s) imported in code but not declared: ${result.findings.undeclaredImports.map((u) => u.name).join(", ")}. They may resolve only via transitive deps — declare them explicitly.`,
  );
}

result.verdict = result.blockers.length > 0 ? "red" : result.warnings.length > 0 ? "yellow" : "green";
result.scan.codeReferences = Object.fromEntries([...codeRefs.entries()].map(([k, v]) => [k, [...v].sort()]));
result.scan.configReferences = Object.fromEntries([...configRefs.entries()].map(([k, v]) => [k, [...v].sort()]));

finish(result.blockers.length > 0 ? 1 : 0);

// -------------------------------------------------------------- output ----
function finish(code) {
  if (jsonMode) {
    console.log(JSON.stringify(result, null, 2));
    process.exit(code);
  }
  printReport();
  process.exit(code);
}

function printReport() {
  const light = { red: "🔴 BLOCKED", yellow: "🟡 REVIEW", green: "🟢 CLEAN" }[result.verdict];
  const c = {
    declared: 0, dependencies: 0, devDependencies: 0, installed: 0, notInstalled: 0,
    referencedInCode: 0, referencedInConfig: 0, noReferenceFound: 0, duplicates: 0,
    riskySpecs: 0, licenseFlags: 0, majorMismatches: 0, undeclaredImports: 0, filesScanned: 0,
    ...result.counts,
  };
  const mgr = result.lockfiles.manager ?? "npm";
  console.log(`# Dependency Audit — ${result.projectName}`);
  console.log(`Project: ${result.projectDir}`);
  console.log(`Offline audit (no network): lockfiles, install state, static references, specs, licenses.`);
  console.log("");
  console.log(`## Verdict: ${light}`);
  if (result.blockers.length) {
    console.log("\nBlockers:");
    for (const b of result.blockers) console.log(`- 🔴 ${b}`);
  }
  if (result.warnings.length) {
    console.log("\nWarnings:");
    for (const w of result.warnings) console.log(`- 🟡 ${w}`);
  }
  if (!result.blockers.length && !result.warnings.length) {
    console.log("No blockers or warnings found by the offline checks.");
  }
  for (const n of result.notes) console.log(`- ℹ️ ${n}`);

  console.log("\n## Counts");
  console.log("| Metric | Count |");
  console.log("|---|---|");
  const rows = [
    ["Declared packages", c.declared],
    ["— dependencies", c.dependencies],
    ["— devDependencies", c.devDependencies],
    ["Installed", c.installed],
    ["Declared but not installed (blocker)", c.notInstalled],
    ["Referenced in code", c.referencedInCode],
    ["Referenced in config/scripts", c.referencedInConfig],
    ["No reference found (possibly unused)", c.noReferenceFound],
    ["Duplicates (deps ∩ devDeps)", c.duplicates],
    ["Risky version specs", c.riskySpecs],
    ["License flags", c.licenseFlags],
    ["Major-version mismatches (offline proxy)", c.majorMismatches],
    ["Imported but not declared", c.undeclaredImports],
    ["Files scanned (source + CSS + config)", c.filesScanned],
  ];
  for (const [k, v] of rows) console.log(`| ${k} | ${v} |`);
  if (c.duplicates > 0) console.log("Note: \"Declared packages\" counts unique names; the two section counts include the duplicate(s).");
  console.log(`Lockfiles: ${result.lockfiles.found.length ? result.lockfiles.found.join(", ") : "none"} (manager: ${mgr}, status: ${result.lockfiles.status})`);
  console.log(
    `Version specs: ${result.versionProfile.exact} exact, ${result.versionProfile.caret} caret (^), ${result.versionProfile.tilde} tilde (~), ${result.versionProfile.range} other ranges, ${result.versionProfile.other} other; ${result.versionProfile.pre1} installed pre-1.0 (0.x) packages.`,
  );
  console.log(
    `Licenses (installed): ${result.licenseSummary.ok} permissive/other, ${result.licenseSummary.copyleft} copyleft (GPL/AGPL/LGPL), ${result.licenseSummary.weakCopyleft} weak copyleft (MPL/EPL/EUPL), ${result.licenseSummary.missing} missing, ${result.licenseSummary.unlicensed} UNLICENSED, ${result.licenseSummary.customReference} custom reference. Flags only — not legal advice.`,
  );

  if (result.packages.length) {
    console.log("\n## Packages");
    console.log("| Package | Section | Declared | Installed | License | Reference |");
    console.log("|---|---|---|---|---|---|");
    for (const p of result.packages) {
      const ref = { code: "in code", config: "in config/scripts", none: "⚠️ none found" }[p.reference];
      console.log(
        `| ${p.name} | ${p.section === "dependencies" ? "dep" : "dev"} | ${p.declared} | ${p.installed ? p.installedVersion : "❌ missing"} | ${p.license ?? "—"} | ${ref} |`,
      );
    }
  }

  console.log("\n## Fixes");
  let anyFix = false;
  if (result.findings.notInstalled.length) {
    anyFix = true;
    console.log(`- Install missing packages: \`${INSTALL_CMD[mgr]}\` (missing: ${result.findings.notInstalled.join(", ")})`);
  }
  for (const u of result.findings.possiblyUnused) {
    anyFix = true;
    if (u.note) {
      console.log(`- ${u.name}: no direct reference found, but it is ${u.note}. Keep it while the framework is present; do not remove on this signal alone.`);
    } else {
      console.log(`- ${u.name}: possibly unused. First check dynamic imports, config files, CLI/bin usage, and runtime-loaded plugins. If truly unused: \`${REMOVE_CMD[mgr](u.name)}\`, then run your build/tests.`);
    }
  }
  for (const d of result.findings.duplicates) {
    anyFix = true;
    console.log(`- ${d}: declared in both sections. Keep it in one — runtime code needs it in dependencies; build-only tooling belongs in devDependencies.`);
  }
  for (const r of result.findings.riskySpecs) {
    anyFix = true;
    console.log(`- ${r.name}@${r.spec} (${r.kind}): replace with a pinned published range, e.g. install the version you actually tested and commit the lockfile.`);
  }
  for (const l of result.findings.licenseFlags) {
    anyFix = true;
    console.log(`- ${l.name}: license flag [${l.flag}${l.license ? `: ${l.license}` : ""}] — review whether this license fits how you distribute your project. This is a flag, not legal advice.`);
  }
  for (const m of result.findings.majorMismatches) {
    anyFix = true;
    console.log(`- ${m.name}: declared ${m.spec} but installed ${m.installedVersion}. Run \`${INSTALL_CMD[mgr]}\` to align with the lockfile, or update the declared range deliberately.`);
  }
  for (const u of result.findings.undeclaredImports) {
    anyFix = true;
    console.log(`- ${u.name}: imported in ${u.files.join(", ")} but not declared. Add it explicitly (e.g. \`${mgr === "npm" ? "npm install" : mgr === "pnpm" ? "pnpm add" : mgr === "yarn" ? "yarn add" : "bun add"} ${u.name}\`) so it cannot vanish when transitive deps change.`);
  }
  if (!anyFix && result.blockers.length) console.log("- Resolve the blocker above first, then re-run the audit.");
  if (!anyFix && !result.blockers.length) console.log("- Nothing to fix from the offline checks. For vulnerabilities and latest-version checks (which need the network), run your manager's audit command (e.g. `npm audit` / `pnpm audit`).");
  console.log("\nOffline limits: this audit cannot know the latest published versions or CVEs. Pair it with `npm audit` / `pnpm audit` for vulnerabilities. Unused detection is static and can miss runtime-loaded plugins.");
}
