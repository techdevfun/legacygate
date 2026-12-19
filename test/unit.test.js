import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { loadEstate, validateEstate } from "../dist/estate.js";
import {
  analyze,
  diffAgainstBaseline,
  exposureDays,
  DEFAULT_CONFIG,
} from "../dist/rules.js";
import { renderJson, renderSarif, renderSummary } from "../dist/render.js";

const TODAY = "2026-12-19";

function estateWith({ system = {}, findings = [], assurance, decisions } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "legacygate-unit-"));
  const base = {
    name: "legacy-app",
    owner: "platform-team",
    dataClasses: ["customer-contact"],
    recordCount: 1000,
    internetFacing: false,
    closureDate: "2027-12-31",
    compensatingControls: ["segmentation"],
    ...system,
  };
  writeFileSync(
    join(dir, "inventory.json"),
    JSON.stringify({ systems: [base] }),
  );
  writeFileSync(join(dir, "findings.json"), JSON.stringify({ findings }));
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
    JSON.stringify({
      decisions:
        decisions === undefined
          ? [
              {
                system: "legacy-app",
                decision: "notify-if-customer-data-taken",
                signer: "ciso-office",
                date: "2026-11-01",
                rationale: "Signed in advance.",
              },
            ]
          : decisions,
    }),
  );
  return loadEstate([dir]);
}

function codes(result) {
  return result.hits.map((h) => h.code);
}

const kevOpen = {
  system: "legacy-app",
  cve: "CVE-2017-10271",
  severity: "critical",
  knownExploited: true,
  knownExploitedDate: "2026-11-01",
  reportedDate: "2026-11-01",
  patchedDate: null,
  status: "open",
};

test("clean estate is CONTAINED", () => {
  const result = analyze(estateWith(), TODAY);
  assert.equal(result.verdict, "CONTAINED");
});

test("known-exploited overdue on customer data is EXPOSED", () => {
  const result = analyze(estateWith({ findings: [kevOpen] }), TODAY);
  assert.equal(result.verdict, "EXPOSED");
  assert.ok(codes(result).includes("KEV_OVERDUE"));
  const hit = result.hits.find((h) => h.code === "KEV_OVERDUE");
  assert.equal(hit.exposureDays, 48);
});

test("known-exploited overdue on internet-facing internal data is EXPOSED", () => {
  const result = analyze(
    estateWith({
      system: { dataClasses: ["internal-reports"], internetFacing: true },
      findings: [kevOpen],
      decisions: [],
    }),
    TODAY,
  );
  assert.equal(result.verdict, "EXPOSED");
});

test("known-exploited overdue internal only is REVIEW, not EXPOSED", () => {
  const result = analyze(
    estateWith({
      system: { dataClasses: ["internal-reports"], internetFacing: false },
      findings: [kevOpen],
      decisions: [],
    }),
    TODAY,
  );
  assert.equal(result.verdict, "REVIEW");
  assert.ok(codes(result).includes("KEV_OVERDUE_INTERNAL"));
});

test("known-exploited within SLA is REVIEW with days used", () => {
  const recent = {
    ...kevOpen,
    reportedDate: "2026-12-15",
    knownExploitedDate: "2026-12-15",
  };
  const result = analyze(estateWith({ findings: [recent] }), TODAY);
  assert.equal(result.verdict, "REVIEW");
  assert.ok(codes(result).includes("KEV_WITHIN_SLA"));
});

test("custom SLA can move the EXPOSED boundary", () => {
  const result = analyze(estateWith({ findings: [kevOpen] }), TODAY, {
    ...DEFAULT_CONFIG,
    kevSlaDays: 60,
  });
  assert.equal(result.verdict, "REVIEW");
});

test("patched late known-exploited is REVIEW, patched in time is clean", () => {
  const late = { ...kevOpen, patchedDate: "2026-12-01", status: "patched" };
  const lateResult = analyze(estateWith({ findings: [late] }), TODAY);
  assert.equal(lateResult.verdict, "REVIEW");
  assert.ok(codes(lateResult).includes("KEV_PATCHED_LATE"));
  const fast = { ...kevOpen, patchedDate: "2026-11-10", status: "patched" };
  assert.equal(
    analyze(estateWith({ findings: [fast] }), TODAY).verdict,
    "CONTAINED",
  );
});

test("missing knownExploited flag is UNKNOWN review, never assumed false", () => {
  const unknown = { ...kevOpen, knownExploited: null };
  const result = analyze(estateWith({ findings: [unknown] }), TODAY);
  assert.equal(result.verdict, "REVIEW");
  assert.ok(codes(result).includes("EXPLOIT_STATUS_UNKNOWN"));
});

test("unpatched with no dates has UNKNOWN exposure", () => {
  const undated = { ...kevOpen, reportedDate: null, knownExploitedDate: null };
  const result = analyze(estateWith({ findings: [undated] }), TODAY);
  assert.ok(codes(result).includes("EXPOSURE_UNKNOWN"));
  assert.equal(result.verdict, "REVIEW");
});

test("high severity overdue past patch SLA is REVIEW", () => {
  const high = {
    ...kevOpen,
    cve: "CVE-2026-10002",
    severity: "high",
    knownExploited: false,
    reportedDate: "2026-10-01",
  };
  const result = analyze(estateWith({ findings: [high] }), TODAY);
  assert.ok(codes(result).includes("PATCH_OVERDUE"));
});

test("no owner, no closure date, past closure date are REVIEW", () => {
  assert.ok(
    codes(analyze(estateWith({ system: { owner: null } }), TODAY)).includes(
      "NO_OWNER",
    ),
  );
  assert.ok(
    codes(
      analyze(estateWith({ system: { closureDate: null } }), TODAY),
    ).includes("NO_CLOSURE_DATE"),
  );
  assert.ok(
    codes(
      analyze(estateWith({ system: { closureDate: "2026-01-01" } }), TODAY),
    ).includes("CLOSURE_DATE_PASSED"),
  );
});

test("missing fields are UNKNOWN review findings", () => {
  const dir = mkdtempSync(join(tmpdir(), "legacygate-unit-"));
  writeFileSync(
    join(dir, "inventory.json"),
    JSON.stringify({ systems: [{ name: "bare" }] }),
  );
  const result = analyze(loadEstate([dir]), TODAY);
  assert.equal(result.verdict, "REVIEW");
  for (const code of [
    "NO_OWNER",
    "NO_CLOSURE_DATE",
    "EXPOSURE_SURFACE_UNKNOWN",
    "DATA_CLASSES_UNKNOWN",
    "NO_ASSURANCE_RECORD",
  ]) {
    assert.ok(codes(result).includes(code), code);
  }
});

test("scan and pentest freshness rules", () => {
  const stale = analyze(
    estateWith({
      assurance: [
        {
          system: "legacy-app",
          lastVulnScan: "2026-01-01",
          lastPentest: "2024-01-01",
          detectionSource: "internal-monitoring",
        },
      ],
    }),
    TODAY,
  );
  assert.ok(codes(stale).includes("VULN_SCAN_OVERDUE"));
  assert.ok(codes(stale).includes("PENTEST_OVERDUE"));
  const never = analyze(
    estateWith({
      assurance: [
        {
          system: "legacy-app",
          lastVulnScan: null,
          lastPentest: null,
          detectionSource: null,
        },
      ],
    }),
    TODAY,
  );
  assert.ok(codes(never).includes("NO_VULN_SCAN"));
  assert.ok(codes(never).includes("NO_PENTEST"));
});

test("external detection source is flagged", () => {
  const result = analyze(
    estateWith({
      assurance: [
        {
          system: "legacy-app",
          lastVulnScan: "2026-12-10",
          lastPentest: "2026-06-01",
          detectionSource: "external-regulator-alert",
        },
      ],
    }),
    TODAY,
  );
  assert.ok(codes(result).includes("EXTERNAL_DETECTION"));
});

test("decision record rules: missing, unsigned, incomplete", () => {
  assert.ok(
    codes(analyze(estateWith({ decisions: [] }), TODAY)).includes(
      "NO_DECISION_RECORD",
    ),
  );
  const unsigned = analyze(
    estateWith({
      decisions: [
        {
          system: "legacy-app",
          decision: "do-not-notify",
          signer: null,
          date: null,
          rationale: null,
        },
      ],
    }),
    TODAY,
  );
  assert.ok(codes(unsigned).includes("DECISION_UNSIGNED"));
  assert.ok(codes(unsigned).includes("DECISION_INCOMPLETE"));
  const internal = analyze(
    estateWith({
      system: { dataClasses: ["internal-reports"] },
      decisions: [],
    }),
    TODAY,
  );
  assert.ok(!codes(internal).includes("NO_DECISION_RECORD"));
});

test("unpatched finding with no compensating controls is flagged", () => {
  const result = analyze(
    estateWith({ system: { compensatingControls: [] }, findings: [kevOpen] }),
    TODAY,
  );
  assert.ok(codes(result).includes("NO_COMPENSATING_CONTROL"));
});

test("exposure days use patch date or today", () => {
  const today = Math.floor(Date.UTC(2026, 11, 19) / 86400000);
  assert.equal(exposureDays(kevOpen, today), 48);
  assert.equal(
    exposureDays({ ...kevOpen, patchedDate: "2026-11-11" }, today),
    10,
  );
  assert.equal(
    exposureDays(
      { ...kevOpen, reportedDate: null, knownExploitedDate: null },
      today,
    ),
    null,
  );
});

test("secret-like values are counted, never printed", () => {
  const dir = mkdtempSync(join(tmpdir(), "legacygate-unit-"));
  writeFileSync(
    join(dir, "inventory.json"),
    JSON.stringify({
      systems: [
        {
          name: "legacy-app",
          owner: "platform-team",
          dataClasses: ["customer-contact"],
          recordCount: 1,
          internetFacing: false,
          closureDate: "2027-12-31",
          compensatingControls: [],
          password: "do-not-print-this-value",
        },
      ],
    }),
  );
  const estate = loadEstate([dir]);
  assert.equal(estate.secretPresence, 1);
  const result = analyze(estate, TODAY);
  assert.ok(codes(result).includes("SECRET_IN_INPUT"));
  assert.ok(!renderJson(result).includes("do-not-print-this-value"));
  assert.ok(!renderSarif(result).includes("do-not-print-this-value"));
  assert.ok(!renderSummary(result).includes("do-not-print-this-value"));
});

test("empty inventory is REVIEW, not contained", () => {
  const result = analyze(loadEstate([]), TODAY);
  assert.equal(result.verdict, "REVIEW");
  assert.ok(codes(result).includes("NO_SYSTEMS"));
});

test("validate reports errors and unknown warnings", () => {
  const dir = mkdtempSync(join(tmpdir(), "legacygate-unit-"));
  writeFileSync(
    join(dir, "inventory.json"),
    JSON.stringify({ systems: [{ name: "x", closureDate: "31-12-2028" }] }),
  );
  const issues = validateEstate(loadEstate([dir]));
  assert.ok(
    issues.some((i) => i.level === "error" && i.message.includes("YYYY-MM-DD")),
  );
  assert.ok(
    issues.some((i) => i.level === "warning" && i.message.includes("UNKNOWN")),
  );
});

test("sarif and summary render verdicts and codes", () => {
  const result = analyze(estateWith({ findings: [kevOpen] }), TODAY);
  const sarif = JSON.parse(renderSarif(result));
  assert.equal(sarif.version, "2.1.0");
  assert.ok(
    sarif.runs[0].results.some(
      (r) => r.ruleId === "KEV_OVERDUE" && r.level === "error",
    ),
  );
  assert.ok(renderSummary(result).includes("EXPOSED"));
  const json = JSON.parse(renderJson(result));
  assert.equal(json.verdict, "EXPOSED");
  assert.equal(json.systems[0].name, "legacy-app");
});

test("diff detects regression, improvement and new findings", () => {
  const clean = analyze(estateWith(), TODAY);
  const baseline = JSON.parse(renderJson(clean));
  const worse = analyze(estateWith({ findings: [kevOpen] }), TODAY);
  const diff = diffAgainstBaseline(worse, baseline);
  assert.equal(diff.regressed, true);
  assert.ok(diff.lines.some((l) => l.includes("regression")));
  const same = diffAgainstBaseline(clean, baseline);
  assert.equal(same.regressed, false);
  const worseBaseline = JSON.parse(renderJson(worse));
  const improved = diffAgainstBaseline(clean, worseBaseline);
  assert.equal(improved.regressed, false);
  assert.ok(improved.lines.some((l) => l.includes("improved")));
});
