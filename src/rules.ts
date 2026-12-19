import {
  parseDay,
  todayDay,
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

function findingHits(
  system: LegacySystem,
  findings: VulnFinding[],
  today: number,
  config: GateConfig,
): RuleHit[] {
  const hits: RuleHit[] = [];
  const sensitive = holdsCustomerData(system) || system.internetFacing === true;
  for (const finding of findings) {
    const days = exposureDays(finding, today);
    const patched = isPatched(finding);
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
          `${finding.cve} is unpatched with no reportedDate or knownExploitedDate; exposure time is UNKNOWN`,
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
  }
  return hits;
}

function governanceHits(
  system: LegacySystem,
  assurance: Assurance | undefined,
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
  if (closure === null) {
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
  if (!assurance) {
    hits.push(
      hit(
        "review",
        "NO_ASSURANCE_RECORD",
        system.name,
        "no assurance record; last vulnerability scan and penetration test are UNKNOWN",
      ),
    );
  } else {
    const scan = parseDay(assurance.lastVulnScan);
    if (scan === null) {
      hits.push(
        hit(
          "review",
          "NO_VULN_SCAN",
          system.name,
          "no vulnerability scan date recorded; unmeasured is not low risk",
        ),
      );
    } else if (today - scan > config.scanMaxAgeDays) {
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
    if (pentest === null) {
      hits.push(
        hit(
          "review",
          "NO_PENTEST",
          system.name,
          "no penetration test date recorded",
        ),
      );
    } else if (today - pentest > config.pentestMaxAgeDays) {
      hits.push(
        hit(
          "review",
          "PENTEST_OVERDUE",
          system.name,
          `last penetration test was ${today - pentest} days ago (limit ${config.pentestMaxAgeDays})`,
        ),
      );
    }
    if (
      assurance.detectionSource &&
      EXTERNAL_DETECTION.test(assurance.detectionSource)
    ) {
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
    if (!decision.date || !decision.rationale) {
      hits.push(
        hit(
          "review",
          "DECISION_INCOMPLETE",
          system.name,
          "a disclosure decision record is missing its date or rationale",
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
    const assurance = estate.assurance.find((a) => a.system === system.name);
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
          "owner named, closure date in the future, scan and pentest in date, no overdue unpatched findings",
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
  return { regressed, lines };
}
