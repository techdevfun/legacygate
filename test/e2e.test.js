import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const CLI = new URL("../dist/cli.js", import.meta.url).pathname;
const ROOT = new URL("..", import.meta.url).pathname;

function run(args) {
  const proc = spawnSync("node", [CLI, ...args], {
    encoding: "utf8",
    cwd: ROOT,
  });
  return { code: proc.status, out: `${proc.stdout}${proc.stderr}` };
}

test("hmrc-shape example is EXPOSED with exit 1", () => {
  const { code, out } = run([
    "scan",
    "examples/hmrc-shape",
    "--today",
    "2026-12-19",
  ]);
  assert.equal(code, 1);
  assert.match(out, /verdict: EXPOSED/);
  assert.match(out, /KEV_OVERDUE/);
  assert.match(out, /NO_OWNER/);
  assert.match(out, /NO_VULN_SCAN/);
  assert.match(out, /DECISION_UNSIGNED/);
});

test("clean example is CONTAINED with exit 0", () => {
  const { code, out } = run([
    "scan",
    "examples/clean",
    "--today",
    "2026-12-19",
  ]);
  assert.equal(code, 0);
  assert.match(out, /verdict: CONTAINED/);
});

test("mixed example is REVIEW with exit 2, fail-on changes the gate", () => {
  assert.equal(
    run(["scan", "examples/mixed", "--today", "2026-12-19"]).code,
    2,
  );
  assert.equal(
    run([
      "scan",
      "examples/mixed",
      "--today",
      "2026-12-19",
      "--fail-on",
      "exposed",
    ]).code,
    0,
  );
  assert.equal(
    run([
      "scan",
      "examples/hmrc-shape",
      "--today",
      "2026-12-19",
      "--fail-on",
      "never",
    ]).code,
    0,
  );
});

test("json, sarif and summary outputs", () => {
  const dir = mkdtempSync(join(tmpdir(), "legacygate-e2e-"));
  const sarifPath = join(dir, "out.sarif");
  const summaryPath = join(dir, "summary.md");
  const { code, out } = run([
    "scan",
    "examples/hmrc-shape",
    "--today",
    "2026-12-19",
    "--json",
    "--sarif",
    sarifPath,
    "--summary",
    summaryPath,
  ]);
  assert.equal(code, 1);
  assert.equal(JSON.parse(out).verdict, "EXPOSED");
  const sarif = JSON.parse(readFileSync(sarifPath, "utf8"));
  assert.equal(sarif.runs[0].tool.driver.name, "legacygate");
  assert.match(readFileSync(summaryPath, "utf8"), /EXPOSED/);
});

test("inventory and explain", () => {
  const inventory = run([
    "inventory",
    "examples/mixed",
    "--today",
    "2026-12-19",
  ]);
  assert.equal(inventory.code, 0);
  assert.match(inventory.out, /old-reporting-box/);
  const explain = run([
    "explain",
    "legacy-contact-centre",
    "examples/hmrc-shape",
    "--today",
    "2026-12-19",
  ]);
  assert.equal(explain.code, 1);
  assert.match(explain.out, /why not contained/);
  assert.equal(run(["explain", "nope", "examples/clean"]).code, 2);
});

test("init scaffolds, validate passes, scan runs on the scaffold", () => {
  const dir = join(mkdtempSync(join(tmpdir(), "legacygate-e2e-")), "estate");
  assert.equal(run(["init", dir]).code, 0);
  for (const name of [
    "inventory.json",
    "findings.json",
    "assurance.json",
    "decisions.json",
  ]) {
    assert.ok(existsSync(join(dir, name)), name);
  }
  assert.equal(run(["validate", dir]).code, 0);
  const scan = run(["scan", dir, "--today", "2026-12-19"]);
  assert.equal(scan.code, 0);
  assert.match(scan.out, /CONTAINED/);
  // init never overwrites existing files
  assert.match(run(["init", dir]).out, /keep existing/);
});

test("validate fails on bad dates and missing input", () => {
  const dir = mkdtempSync(join(tmpdir(), "legacygate-e2e-"));
  writeFileSync(
    join(dir, "inventory.json"),
    JSON.stringify({ systems: [{ name: "x", closureDate: "soon" }] }),
  );
  assert.equal(run(["validate", dir]).code, 2);
  assert.equal(
    run(["scan", join(dir, "missing-dir"), "--today", "2026-12-19"]).code,
    2,
  );
});

test("diff regression exits 1, no regression exits 0", () => {
  const dir = mkdtempSync(join(tmpdir(), "legacygate-e2e-"));
  const baseline = join(dir, "baseline.json");
  const clean = execFileSync(
    "node",
    [CLI, "scan", "examples/clean", "--today", "2026-12-19", "--json"],
    { encoding: "utf8", cwd: ROOT },
  );
  writeFileSync(baseline, clean);
  const same = run([
    "diff",
    "--baseline",
    baseline,
    "examples/clean",
    "--today",
    "2026-12-19",
  ]);
  assert.equal(same.code, 0);
  assert.match(same.out, /no regression/);
  const worse = run([
    "diff",
    "--baseline",
    baseline,
    "examples/hmrc-shape",
    "--today",
    "2026-12-19",
  ]);
  assert.equal(worse.code, 1);
  assert.match(worse.out, /REGRESSION/);
});

test("playbook with and without input", () => {
  assert.match(run(["playbook"]).out, /notify-or-not/);
  const withInput = run([
    "playbook",
    "examples/hmrc-shape",
    "--today",
    "2026-12-19",
  ]);
  assert.equal(withInput.code, 0);
  assert.match(withInput.out, /legacy-contact-centre/);
});

test("help and unknown command", () => {
  assert.equal(run(["--help"]).code, 0);
  assert.match(run(["--help"]).out, /legacygate scan/);
  assert.equal(run(["bogus", "examples/clean"]).code, 2);
});
