import {
  parseDay,
  todayDay,
  SECTION_NAMES,
  type Assurance,
  type DecisionRecord,
  type Estate,
  type LegacySystem,
  type VulnFinding,
} from "./estate.js";

export type Verdict = "EXPOSED" | "REVIEW" | "CONTAINED";
export type Level = "exposed" | "review" | "info";

export interface RuleHit {
  level: Level;
  code: string;
  system: string;
  message: string;
  exposureDays: number | null;
}

export interface SystemResult {
  name: string;
  verdict: Verdict;
  owner: string | null;
  closureDate: string | null;
  internetFacing: boolean | null;
  recordCount: number | null;
  dataClasses: string[];
  hits: RuleHit[];
}

export interface ScanResult {
  verdict: Verdict;
  today: string;
  systems: SystemResult[];
  hits: RuleHit[];
  secretPresence: number;
  loadErrors: string[];
}

export interface GateConfig {
  /** Days allowed to patch a known-exploited flaw. Default 14. */
  kevSlaDays: number;
  /** Days allowed to patch other critical/high flaws. Default 30. */
  patchSlaDays: number;
  /** Max age of the last vulnerability scan. Default 90. */
  scanMaxAgeDays: number;
  /** Max age of the last penetration test. Default 365. */
  pentestMaxAgeDays: number;
}

export const DEFAULT_CONFIG: GateConfig = {
  kevSlaDays: 14,
  patchSlaDays: 30,
  scanMaxAgeDays: 90,
  pentestMaxAgeDays: 365,
};

const CUSTOMER_DATA =
  /customer|client|personal|contact|taxpayer|patient|account/i;
const EXTERNAL_DETECTION =
  /external|regulator|third.?party|ncsc|vendor|researcher/i;

export function holdsCustomerData(system: LegacySystem): boolean {
  return system.dataClasses.some((entry) => CUSTOMER_DATA.test(entry));
}

export function isPatched(finding: VulnFinding): boolean {
  if (finding.patchedDate) return true;
  return (
    finding.status === "patched" ||
    finding.status === "closed" ||
    finding.status === "fixed"
  );
}

/** Days from report (or known-exploited date) to patch, or to today. */
export function exposureDays(
  finding: VulnFinding,
  today: number,
): number | null {
  const start =
    parseDay(finding.reportedDate) ?? parseDay(finding.knownExploitedDate);
  if (start === null) return null;
  const end = parseDay(finding.patchedDate) ?? today;
  return Math.max(0, end - start);
}

function hit(
  level: Level,
  code: string,
  system: string,
  message: string,
  days: number | null = null,
): RuleHit {
  return { level, code, system, message, exposureDays: days };
}

const KNOWN_SEVERITIES = new Set(["critical", "high", "medium", "low", "none"]);
const PATCHED_STATUSES = new Set(["patched", "closed", "fixed"]);
const OPEN_STATUSES = new Set(["open", "unpatched"]);
const KNOWN_STATUSES = new Set([...PATCHED_STATUSES, ...OPEN_STATUSES]);

/** INVALID_DATE / FUTURE_DATE hits for one dated field, if any. */
function dateHits(
  systemName: string,
  label: string,
  value: string | null,
  today: number,
): RuleHit[] {
  if (value === null) return [];
  const day = parseDay(value);
  if (day === null) {
    return [
      hit(
        "review",
        "INVALID_DATE",
        systemName,
        `${label} "${value}" is not a real calendar date (YYYY-MM-DD); the date is UNKNOWN, not guessed`,
      ),
    ];
  }
  if (day > today) {
    return [
      hit(
        "review",
        "FUTURE_DATE",
        systemName,
        `${label} ${value} is in the future; a future date cannot prove anything was done`,
      ),
    ];
  }
  return [];
}

function findingHits(
  system: LegacySystem,
  findings: VulnFinding[],
  today: number,
  config: GateConfig,
): RuleHit[] {
  const hits: RuleHit[] = [];
  const sensitive = holdsCustomerData(system) || system.internetFacing === true;
  for (const finding of findings) {
    const hitsBefore = hits.length;
    const days = exposureDays(finding, today);
    const patched = isPatched(finding);
    hits.push(
      ...dateHits(
        system.name,
        `${finding.cve} reportedDate`,
        finding.reportedDate,
        today,
      ),
      ...dateHits(
        system.name,
        `${finding.cve} knownExploitedDate`,
        finding.knownExploitedDate,
        today,
      ),
      ...dateHits(
        system.name,
        `${finding.cve} patchedDate`,
        finding.patchedDate,
        today,
      ),
    );
    const reportedDay = parseDay(finding.reportedDate);
    const kevDay = parseDay(finding.knownExploitedDate);
    const patchedDay = parseDay(finding.patchedDate);
    if (
      patchedDay !== null &&
      ((reportedDay !== null && patchedDay < reportedDay) ||
        (kevDay !== null && patchedDay < kevDay))
    ) {
      hits.push(
        hit(
          "review",
          "PATCHED_BEFORE_REPORTED",
          system.name,
          `${finding.cve} was patched (${finding.patchedDate}) before it was reported (${finding.reportedDate ?? finding.knownExploitedDate}); the dates contradict each other, so exposure is UNKNOWN`,
          days,
        ),
      );
    }
    if (finding.status !== null && !KNOWN_STATUSES.has(finding.status)) {
      hits.push(
        hit(
          "review",
          "STATUS_UNKNOWN",
          system.name,
          `${finding.cve} has unrecognised status "${finding.status}" (expected open, unpatched, patched, closed or fixed); whether it is patched is UNKNOWN`,
          days,
        ),
      );
    }
    if (
      finding.status !== null &&
      PATCHED_STATUSES.has(finding.status) &&
      patchedDay === null
    ) {
      hits.push(
        hit(
          "review",
          "PATCHED_DATE_UNKNOWN",
          system.name,
          `${finding.cve} has status "${finding.status}" but no usable patchedDate; when it was patched is UNKNOWN`,
          days,
        ),
      );
    }
    if (
      finding.status !== null &&
      OPEN_STATUSES.has(finding.status) &&
      patchedDay !== null
    ) {
      hits.push(
        hit(
          "review",
          "STATUS_DATE_MISMATCH",
          system.name,
          `${finding.cve} has status "${finding.status}" but also a patchedDate (${finding.patchedDate}); the record contradicts itself`,
          days,
        ),
      );
    }
    if (kevDay !== null && finding.knownExploited === false) {
      hits.push(
        hit(
          "review",
          "EXPLOIT_FLAG_MISMATCH",
          system.name,
          `${finding.cve} has a knownExploitedDate (${finding.knownExploitedDate}) but knownExploited is false; exploit status is UNKNOWN`,
          days,
        ),
      );
    }
    if (
      !patched &&
      (finding.severity === null || !KNOWN_SEVERITIES.has(finding.severity))
    ) {
      hits.push(
        hit(
          "review",
          "SEVERITY_UNKNOWN",
          system.name,
          `${finding.cve} is unpatched with ${finding.severity === null ? "no severity" : `unrecognised severity "${finding.severity}"`} (expected critical, high, medium, low or none); severity is UNKNOWN, not assumed low`,
          days,
        ),
      );
    }
    if (finding.knownExploited === null && !patched) {
      hits.push(
        hit(
          "review",
          "EXPLOIT_STATUS_UNKNOWN",
          system.name,
          `${finding.cve} has no knownExploited flag; exploit status is UNKNOWN, not assumed safe`,
          days,
        ),
      );
    }
    if (patched) {
      if (
        days !== null &&
        finding.knownExploited === true &&
        days > config.kevSlaDays
      ) {
        hits.push(
          hit(
            "review",
            "KEV_PATCHED_LATE",
            system.name,
            `${finding.cve} was known-exploited and took ${days} days to patch (SLA ${config.kevSlaDays}); check what was reachable in that window`,
            days,
          ),
        );
      }
      continue;
    }
    if (days === null) {
      hits.push(
        hit(
          "review",
          "EXPOSURE_UNKNOWN",
          system.name,
          `${finding.cve} is unpatched with no usable reportedDate or knownExploitedDate; exposure time is UNKNOWN`,
        ),
      );
      continue;
    }
    if (finding.knownExploited === true && days > config.kevSlaDays) {
      if (sensitive) {
        hits.push(
          hit(
            "exposed",
            "KEV_OVERDUE",
            system.name,
            `${finding.cve} is known-exploited, unpatched for ${days} days (SLA ${config.kevSlaDays}), on a system ${system.internetFacing === true ? "facing the internet" : "holding customer data"}`,
            days,
          ),
        );
      } else {
        hits.push(
          hit(
            "review",
            "KEV_OVERDUE_INTERNAL",
            system.name,
            `${finding.cve} is known-exploited and unpatched for ${days} days (SLA ${config.kevSlaDays}); not marked internet-facing or customer-data, so REVIEW rather than EXPOSED`,
            days,
          ),
        );
      }
    } else if (finding.knownExploited === true) {
      hits.push(
        hit(
          "review",
          "KEV_WITHIN_SLA",
          system.name,
          `${finding.cve} is known-exploited and unpatched; ${days} of ${config.kevSlaDays} SLA days used`,
          days,
        ),
      );
    } else if (
      (finding.severity === "critical" || finding.severity === "high") &&
      days > config.patchSlaDays
    ) {
      hits.push(
        hit(
          "review",
          "PATCH_OVERDUE",
          system.name,
          `${finding.cve} (${finding.severity}) is unpatched for ${days} days (SLA ${config.patchSlaDays})`,
          days,
        ),
      );
    }
    if (system.compensatingControls.length === 0) {
      hits.push(
        hit(
          "review",
          "NO_COMPENSATING_CONTROL",
          system.name,
          `${finding.cve} is unpatched and no compensating controls are recorded for this system`,
          days,
        ),
      );
    }
    // Policy, stated plainly: known-exploited flaws gate at the KEV SLA
    // and critical/high at the patch SLA. A medium, low or none finding
    // (or a critical/high still inside its SLA) does not gate, but it is
    // still listed here so CONTAINED never hides an open finding.
    if (!hits.slice(hitsBefore).some((h) => h.level !== "info")) {
      hits.push(
        hit(
          "info",
          "OPEN_FINDING",
          system.name,
          `${finding.cve} (${finding.severity}) is unpatched for ${days} days and inside the stated policy (known-exploited SLA ${config.kevSlaDays} days, critical/high SLA ${config.patchSlaDays} days, medium/low/none tracked without a patch SLA)`,
          days,
        ),
      );
    }
  }
  return hits;
}

function governanceHits(
  system: LegacySystem,
  assuranceRecords: Assurance[],
  decisions: DecisionRecord[],
  today: number,
  config: GateConfig,
): RuleHit[] {
  const hits: RuleHit[] = [];
  if (!system.owner) {
    hits.push(
      hit(
        "review",
        "NO_OWNER",
        system.name,
        "no named owner; nobody is accountable for patching or closure",
      ),
    );
  }
  const closure = parseDay(system.closureDate);
  if (system.closureDate !== null && closure === null) {
    hits.push(
      hit(
        "review",
        "INVALID_DATE",
        system.name,
        `closureDate "${system.closureDate}" is not a real calendar date (YYYY-MM-DD); the closure plan date is UNKNOWN`,
      ),
    );
  } else if (closure === null) {
    hits.push(
      hit(
        "review",
        "NO_CLOSURE_DATE",
        system.name,
        'no closure or migration date; "being migrated" without a date is not a plan',
      ),
    );
  } else if (closure < today) {
    hits.push(
      hit(
        "review",
        "CLOSURE_DATE_PASSED",
        system.name,
        `closure date ${system.closureDate} has passed and the system is still in the inventory`,
      ),
    );
  }
  if (system.internetFacing === null) {
    hits.push(
      hit(
        "review",
        "EXPOSURE_SURFACE_UNKNOWN",
        system.name,
        "internetFacing is UNKNOWN (field missing or not a boolean)",
      ),
    );
  }
  if (system.dataClasses.length === 0) {
    hits.push(
      hit(
        "review",
        "DATA_CLASSES_UNKNOWN",
        system.name,
        "dataClasses is empty; what this system holds is UNKNOWN",
      ),
    );
  }
  if (system.recordCount === null) {
    hits.push(
      hit(
        "review",
        "RECORD_COUNT_UNKNOWN",
        system.name,
        "recordCount is UNKNOWN (field missing, not a number, or negative); how much data is at stake is unmeasured",
      ),
    );
  }
  if (assuranceRecords.length === 0) {
    hits.push(
      hit(
        "review",
        "NO_ASSURANCE_RECORD",
        system.name,
        "no assurance record; last vulnerability scan and penetration test are UNKNOWN",
      ),
    );
  } else {
    if (assuranceRecords.length > 1) {
      hits.push(
        hit(
          "review",
          "DUPLICATE_ASSURANCE",
          system.name,
          `${assuranceRecords.length} assurance records name this system; every record is checked below instead of taking the first, so a stale record cannot hide behind a fresh one`,
        ),
      );
    }
    // Every record is checked: a fresh record never hides a stale,
    // future-dated or externally-detected one for the same system.
    for (const assurance of assuranceRecords) {
      hits.push(
        ...dateHits(system.name, "lastVulnScan", assurance.lastVulnScan, today),
        ...dateHits(system.name, "lastPentest", assurance.lastPentest, today),
      );
      const scan = parseDay(assurance.lastVulnScan);
      if (assurance.lastVulnScan === null) {
        hits.push(
          hit(
            "review",
            "NO_VULN_SCAN",
            system.name,
            "no vulnerability scan date recorded; unmeasured is not low risk",
          ),
        );
      } else if (
        scan !== null &&
        scan <= today &&
        today - scan > config.scanMaxAgeDays
      ) {
        hits.push(
          hit(
            "review",
            "VULN_SCAN_OVERDUE",
            system.name,
            `last vulnerability scan was ${today - scan} days ago (limit ${config.scanMaxAgeDays})`,
          ),
        );
      }
      const pentest = parseDay(assurance.lastPentest);
      if (assurance.lastPentest === null) {
        hits.push(
          hit(
            "review",
            "NO_PENTEST",
            system.name,
            "no penetration test date recorded",
          ),
        );
      } else if (
        pentest !== null &&
        pentest <= today &&
        today - pentest > config.pentestMaxAgeDays
      ) {
        hits.push(
          hit(
            "review",
            "PENTEST_OVERDUE",
            system.name,
            `last penetration test was ${today - pentest} days ago (limit ${config.pentestMaxAgeDays})`,
          ),
        );
      }
      if (!assurance.detectionSource) {
        hits.push(
          hit(
            "review",
            "DETECTION_SOURCE_UNKNOWN",
            system.name,
            "assurance record has no detectionSource; who would find an intrusion is UNKNOWN",
          ),
        );
      } else if (EXTERNAL_DETECTION.test(assurance.detectionSource)) {
        hits.push(
          hit(
            "review",
            "EXTERNAL_DETECTION",
            system.name,
            `detection source is "${assurance.detectionSource}"; the estate did not find this itself`,
          ),
        );
      }
    }
  }
  const own = decisions.filter((d) => d.system === system.name);
  if (holdsCustomerData(system) && own.length === 0) {
    hits.push(
      hit(
        "review",
        "NO_DECISION_RECORD",
        system.name,
        "holds customer data but has no notify-or-not decision record with a named signer",
      ),
    );
  }
  for (const decision of own) {
    hits.push(...dateHits(system.name, "decision date", decision.date, today));
    if (!decision.signer) {
      hits.push(
        hit(
          "review",
          "DECISION_UNSIGNED",
          system.name,
          "a disclosure decision record exists but has no signer; nobody owns the call",
        ),
      );
    }
    if (!decision.decision || !decision.date || !decision.rationale) {
      hits.push(
        hit(
          "review",
          "DECISION_INCOMPLETE",
          system.name,
          "a disclosure decision record is missing its decision, date or rationale",
        ),
      );
    }
  }
  return hits;
}

export function verdictOf(hits: RuleHit[]): Verdict {
  if (hits.some((h) => h.level === "exposed")) return "EXPOSED";
  if (hits.some((h) => h.level === "review")) return "REVIEW";
  return "CONTAINED";
}

export function analyze(
  estate: Estate,
  todayInput: string | null,
  config: GateConfig = DEFAULT_CONFIG,
): ScanResult {
  const today = todayDay(todayInput);
  const todayIso = new Date(today * 86400000).toISOString().slice(0, 10);
  const systems: SystemResult[] = estate.systems.map((system) => {
    const findings = estate.findings.filter((f) => f.system === system.name);
    const assurance = estate.assurance.filter((a) => a.system === system.name);
    const hits = [
      ...findingHits(system, findings, today, config),
      ...governanceHits(system, assurance, estate.decisions, today, config),
    ];
    if (hits.length === 0) {
      hits.push(
        hit(
          "info",
          "CONTAINED_CHECKS_PASS",
          system.name,
          "owner named, closure date in the future, scan and pentest in date, no known-exploited or critical/high finding past its SLA",
        ),
      );
    }
    return {
      name: system.name,
      verdict: verdictOf(hits),
      owner: system.owner,
      closureDate: system.closureDate,
      internetFacing: system.internetFacing,
      recordCount: system.recordCount,
      dataClasses: system.dataClasses,
      hits,
    };
  });
  const allHits = systems.flatMap((s) => s.hits);
  if (estate.secretPresence > 0) {
    allHits.push(
      hit(
        "review",
        "SECRET_IN_INPUT",
        "(input)",
        `input carries ${estate.secretPresence} secret-like value(s); values are never printed, but treat the input file as a credential`,
      ),
    );
  }
  if (estate.systems.length === 0) {
    allHits.push(
      hit(
        "review",
        "NO_SYSTEMS",
        "(input)",
        "no systems in the inventory input; nothing was measured",
      ),
    );
  }
  for (const error of estate.loadErrors) {
    allHits.push(hit("review", "INPUT_ERROR", "(input)", error));
  }
  // Dropped or malformed input is a REVIEW hit in scan itself, not only
  // a validate warning: the CI gate runs scan.
  for (const issue of estate.inputIssues) {
    allHits.push(hit("review", "INPUT_ERROR", "(input)", issue));
  }
  for (const section of SECTION_NAMES) {
    if (!estate.sectionsPresent[section]) {
      allHits.push(
        hit(
          "review",
          "SECTION_NOT_SUPPLIED",
          "(input)",
          `${section} not supplied; "not supplied" is UNKNOWN, not the same as "supplied and empty" (supply an empty ${section} array if there is genuinely nothing)`,
        ),
      );
    }
  }
  const names = new Set(estate.systems.map((s) => s.name));
  const seenNames = new Set<string>();
  for (const system of estate.systems) {
    if (seenNames.has(system.name)) {
      allHits.push(
        hit(
          "review",
          "DUPLICATE_SYSTEM",
          "(input)",
          `duplicate system name "${system.name}" in the inventory; findings, assurance and decisions cannot be matched to it unambiguously`,
        ),
      );
    }
    seenNames.add(system.name);
  }
  for (const finding of estate.findings) {
    if (!names.has(finding.system)) {
      allHits.push(
        hit(
          "review",
          "ORPHAN_FINDING",
          "(input)",
          `finding ${finding.cve} names system "${finding.system}", which is not in the inventory; it was not measured against any system (check for a typo)`,
        ),
      );
    }
  }
  for (const record of estate.assurance) {
    if (!names.has(record.system)) {
      allHits.push(
        hit(
          "review",
          "ORPHAN_ASSURANCE",
          "(input)",
          `assurance record names system "${record.system}", which is not in the inventory; it covers no measured system (check for a typo)`,
        ),
      );
    }
  }
  for (const decision of estate.decisions) {
    if (!names.has(decision.system)) {
      allHits.push(
        hit(
          "review",
          "ORPHAN_DECISION",
          "(input)",
          `decision record names system "${decision.system}", which is not in the inventory; it signs for no measured system (check for a typo)`,
        ),
      );
    }
  }
  return {
    verdict: verdictOf(allHits),
    today: todayIso,
    systems,
    hits: allHits,
    secretPresence: estate.secretPresence,
    loadErrors: estate.loadErrors,
  };
}

export interface DiffResult {
  regressed: boolean;
  lines: string[];
}

const RANK: Record<Verdict, number> = { CONTAINED: 0, REVIEW: 1, EXPOSED: 2 };

/** Compare a fresh scan against a baseline scan JSON (from --json). */
export function diffAgainstBaseline(
  current: ScanResult,
  baseline: unknown,
): DiffResult {
  const lines: string[] = [];
  let regressed = false;
  const base = (
    baseline && typeof baseline === "object" ? baseline : {}
  ) as Record<string, unknown>;
  const baseSystems = Array.isArray(base["systems"]) ? base["systems"] : [];
  const baseByName = new Map<
    string,
    { verdict: Verdict; codes: Set<string> }
  >();
  for (const entry of baseSystems) {
    const r = (entry && typeof entry === "object" ? entry : {}) as Record<
      string,
      unknown
    >;
    const name = typeof r["name"] === "string" ? r["name"] : null;
    const verdict =
      typeof r["verdict"] === "string" ? (r["verdict"] as Verdict) : null;
    if (!name || !verdict || !(verdict in RANK)) continue;
    const codes = new Set<string>();
    if (Array.isArray(r["hits"])) {
      for (const h of r["hits"]) {
        const hr = (h && typeof h === "object" ? h : {}) as Record<
          string,
          unknown
        >;
        if (typeof hr["code"] === "string" && hr["level"] !== "info")
          codes.add(hr["code"]);
      }
    }
    baseByName.set(name, { verdict, codes });
  }
  for (const system of current.systems) {
    const before = baseByName.get(system.name);
    if (!before) {
      lines.push(
        `new system ${system.name}: ${system.verdict} (not in baseline)`,
      );
      if (system.verdict !== "CONTAINED") regressed = true;
      continue;
    }
    if (RANK[system.verdict] > RANK[before.verdict]) {
      lines.push(
        `${system.name}: ${before.verdict} -> ${system.verdict} (regression)`,
      );
      regressed = true;
    } else if (RANK[system.verdict] < RANK[before.verdict]) {
      lines.push(
        `${system.name}: ${before.verdict} -> ${system.verdict} (improved)`,
      );
    } else {
      lines.push(`${system.name}: ${system.verdict} (unchanged)`);
    }
    for (const h of system.hits) {
      if (h.level !== "info" && !before.codes.has(h.code)) {
        lines.push(`  new finding ${h.code} on ${system.name}: ${h.message}`);
        regressed = true;
      }
    }
  }
  for (const name of baseByName.keys()) {
    if (!current.systems.some((s) => s.name === name)) {
      lines.push(
        `system ${name} left the inventory (closed or dropped; confirm which)`,
      );
    }
  }
  // Input-level hits (orphans, dropped entries, missing sections,
  // secrets) regress too: they are REVIEW in scan, so a clean baseline
  // must not diff clean against them.
  const baseInputCodes = new Set<string>();
  if (Array.isArray(base["inputHits"])) {
    for (const h of base["inputHits"]) {
      const hr = (h && typeof h === "object" ? h : {}) as Record<
        string,
        unknown
      >;
      if (typeof hr["code"] === "string" && hr["level"] !== "info")
        baseInputCodes.add(hr["code"]);
    }
  }
  for (const h of current.hits.filter((entry) => entry.system === "(input)")) {
    if (h.level !== "info" && !baseInputCodes.has(h.code)) {
      lines.push(`  new input finding ${h.code}: ${h.message}`);
      regressed = true;
    }
  }
  return { regressed, lines };
}
