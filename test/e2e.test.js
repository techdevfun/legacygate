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

// --- Gap-fill regression tests: CLI flag handling and false-clean
// probes must stay fixed. ---

function writeEstate(
  dir,
  { system = {}, findings = [], assurance, decisions } = {},
) {
  const base = {
    name: "legacy-app",
    owner: "platform-team",
    dataClasses: ["internal-reports"],
    recordCount: 10,
    internetFacing: false,
    closureDate: "2027-12-31",
    compensatingControls: ["segmentation"],
    ...system,
  };
  writeFileSync(
    join(dir, "inventory.json"),
    JSON.stringify({ systems: [base] }),
  );
  if (findings !== null) {
    writeFileSync(join(dir, "findings.json"), JSON.stringify({ findings }));
  }
  writeFileSync(
    join(dir, "assurance.json"),
    JSON.stringify({
      assurance:
        assurance === undefined
          ? [
              {
                system: "legacy-app",
                lastVulnScan: "2026-12-10",
                lastPentest: "2026-06-01",
                detectionSource: "internal-monitoring",
              },
            ]
          : assurance,
    }),
  );
  writeFileSync(
    join(dir, "decisions.json"),
    JSON.stringify({ decisions: decisions === undefined ? [] : decisions }),
  );
  return dir;
}

test("every command --help/-h prints help, exits 0, creates nothing", () => {
  const dir = mkdtempSync(join(tmpdir(), "legacygate-e2e-"));
  for (const command of [
    "scan",
    "inventory",
    "explain",
    "diff",
    "validate",
    "init",
    "playbook",
  ]) {
    for (const flag of ["--help", "-h"]) {
      const proc = spawnSync("node", [CLI, command, flag], {
        encoding: "utf8",
        cwd: dir,
      });
      assert.equal(proc.status, 0, `${command} ${flag}`);
      assert.match(proc.stdout, /legacygate scan/, `${command} ${flag}`);
    }
  }
  assert.ok(
    !existsSync(join(dir, "--help")),
    "init --help created a directory",
  );
  assert.ok(!existsSync(join(dir, "legacygate-input")));
});

test("invalid flag values are clear errors, never silent fallbacks", () => {
  const bad = [
    ["scan", "examples/clean", "--today", "garbage"],
    ["scan", "examples/clean", "--today", "2026-13-45"],
    ["scan", "examples/clean", "--today", "2026-02-30"],
    ["scan", "examples/clean", "--today"],
    ["scan", "examples/clean", "--fail-on", "bogus"],
    ["scan", "examples/clean", "--kev-sla-days", "abc"],
    ["scan", "examples/clean", "--kev-sla-days", "-5"],
    ["scan", "examples/clean", "--patch-sla-days", "1.5"],
    ["scan", "examples/clean", "--bogus"],
    ["scan", "examples/clean", "--sarif"],
    ["inventory", "examples/clean", "--json"],
    ["validate", "examples/clean", "--today", "2026-02-30"],
    ["init", "a", "b"],
  ];
  for (const args of bad) {
    const { code, out } = run(args);
    assert.equal(code, 2, args.join(" "));
    assert.match(out, /legacygate|usage/, args.join(" "));
    assert.ok(!out.includes("verdict: CONTAINED"), args.join(" "));
  }
  // Valid forms still work, including --flag=value.
  assert.equal(run(["scan", "examples/clean", "--today=2026-12-19"]).code, 0);
});

test("orphan finding and missing findings file scan REVIEW exit 2", () => {
  const orphanDir = writeEstate(
    mkdtempSync(join(tmpdir(), "legacygate-e2e-")),
    {
      findings: [
        {
          system: "app-typo",
          cve: "CVE-2020-0001",
          severity: "critical",
          knownExploited: true,
          knownExploitedDate: "2023-01-01",
          reportedDate: "2023-01-01",
          patchedDate: null,
          status: "open",
        },
      ],
    },
  );
  const orphan = run(["scan", orphanDir, "--today", "2026-12-19"]);
  assert.equal(orphan.code, 2);
  assert.match(orphan.out, /ORPHAN_FINDING/);
  assert.match(orphan.out, /verdict: REVIEW/);

  const missingDir = writeEstate(
    mkdtempSync(join(tmpdir(), "legacygate-e2e-")),
    { findings: null },
  );
  const missing = run(["scan", missingDir, "--today", "2026-12-19"]);
  assert.equal(missing.code, 2);
  assert.match(missing.out, /SECTION_NOT_SUPPLIED/);
  assert.match(missing.out, /findings not supplied/);
});

test("explain surfaces estate input hits instead of CONTAINED", () => {
  const dir = writeEstate(mkdtempSync(join(tmpdir(), "legacygate-e2e-")), {
    system: { clientSecret: "do-not-print-this-value" },
  });
  const scan = run(["scan", dir, "--today", "2026-12-19"]);
  assert.equal(scan.code, 2);
  assert.match(scan.out, /SECRET_IN_INPUT/);
  assert.ok(!scan.out.includes("do-not-print-this-value"));
  const explain = run(["explain", "legacy-app", dir, "--today", "2026-12-19"]);
  assert.equal(explain.code, 2);
  assert.match(explain.out, /SECRET_IN_INPUT/);
  assert.match(explain.out, /\[REVIEW\]/);
  assert.ok(!explain.out.includes("do-not-print-this-value"));
  const inventory = run(["inventory", dir, "--today", "2026-12-19"]);
  assert.match(inventory.out, /SECRET_IN_INPUT/);
  assert.ok(!inventory.out.includes("do-not-print-this-value"));
  const validate = run(["validate", dir]);
  assert.match(validate.out, /SECRET_IN_INPUT/);
  assert.ok(!validate.out.includes("do-not-print-this-value"));
});

test("duplicate system names scan REVIEW exit 2", () => {
  const dir = writeEstate(mkdtempSync(join(tmpdir(), "legacygate-e2e-")));
  const inventory = JSON.parse(
    readFileSync(join(dir, "inventory.json"), "utf8"),
  );
  inventory.systems.push({ ...inventory.systems[0] });
  writeFileSync(join(dir, "inventory.json"), JSON.stringify(inventory));
  const scan = run(["scan", dir, "--today", "2026-12-19"]);
  assert.equal(scan.code, 2);
  assert.match(scan.out, /DUPLICATE_SYSTEM/);
});
