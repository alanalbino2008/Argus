// Runs frontend/test/*.test.ts with Node's own test runner. Each test file is bundled first, with
// "@legacy/x.js" pointing at the real argus/web/js/x.js, so the tests exercise the code that ships.

import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const HERE = fileURLToPath(new URL(".", import.meta.url));
const LEGACY = join(HERE, "..", "argus", "web", "js");
const tests = readdirSync(join(HERE, "test")).filter((f) => f.endsWith(".test.ts") || f.endsWith(".test.tsx"));
const out = mkdtempSync(join(tmpdir(), "argus-tests-"));
try {
  await esbuild.build({
    entryPoints: tests.map((f) => join(HERE, "test", f)), outdir: out, bundle: true, format: "esm", platform: "node",
    target: "node20", jsx: "automatic", jsxImportSource: "preact", outExtension: { ".js": ".mjs" }, logLevel: "warning",
    plugins: [{ name: "legacy", setup(b) { b.onResolve({ filter: /^@legacy\// }, (a) => ({ path: join(LEGACY, a.path.slice(8)) })); } }],
  });
  const files = readdirSync(out).map((f) => join(out, f));
  const run = spawnSync(process.execPath, ["--test", ...files], { stdio: "inherit" });
  process.exitCode = run.status ?? 1;
} finally {
  rmSync(out, { recursive: true, force: true });
}
