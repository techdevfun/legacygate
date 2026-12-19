import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join } from "node:path";

export interface LegacySystem {
  name: string;
  owner: string | null;
  dataClasses: string[];
  recordCount: number | null;
  internetFacing: boolean | null;
  closureDate: string | null;
  compensatingControls: string[];
  /** Fields that were absent in the input, so rules can say UNKNOWN. */
  missing: string[];
}

export interface VulnFinding {
  system: string;
  cve: string;
  severity: string | null;
  knownExploited: boolean | null;
  knownExploitedDate: string | null;
  reportedDate: string | null;
  patchedDate: string | null;
  status: string | null;
}

export interface Assurance {
  system: string;
  lastVulnScan: string | null;
  lastPentest: string | null;
  detectionSource: string | null;
  present: boolean;
}

export interface DecisionRecord {
  system: string;
  decision: string | null;
  signer: string | null;
  date: string | null;
  rationale: string | null;
}

export interface Estate {
  systems: LegacySystem[];
  findings: VulnFinding[];
  assurance: Assurance[];
  decisions: DecisionRecord[];
  /** Count of secret-like values seen in input. Values are never kept. */
  secretPresence: number;
  sourceFiles: string[];
  loadErrors: string[];
}

const SECRET_KEY =
  /^(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)$/i;

function countSecrets(value: unknown): number {
  if (Array.isArray(value)) {
    return value.reduce((sum, item) => sum + countSecrets(item), 0);
  }
  if (value && typeof value === "object") {
    let total = 0;
    for (const [key, inner] of Object.entries(
      value as Record<string, unknown>,
    )) {
      if (
        SECRET_KEY.test(key) &&
        typeof inner === "string" &&
        inner.length > 0
      ) {
        total += 1;
      } else {
        total += countSecrets(inner);
      }
    }
    return total;
  }
  return 0;
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function str(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0
    ? value.trim()
    : null;
}

function strList(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter(
        (v): v is string => typeof v === "string" && v.trim().length > 0,
      )
    : [];
}

function parseSystem(raw: unknown): LegacySystem | null {
  const r = asRecord(raw);
  const name = str(r["name"]) ?? str(r["system"]);
  if (!name) return null;
  const missing: string[] = [];
  if (!("owner" in r)) missing.push("owner");
  if (!("dataClasses" in r) && !("data_classes" in r))
    missing.push("dataClasses");
  if (!("recordCount" in r) && !("record_count" in r))
    missing.push("recordCount");
  if (!("internetFacing" in r) && !("internet_facing" in r))
    missing.push("internetFacing");
  if (
    !("closureDate" in r) &&
    !("closure_date" in r) &&
    !("migrationDate" in r)
  ) {
    missing.push("closureDate");
  }
  const recordRaw = r["recordCount"] ?? r["record_count"];
  const internetRaw = r["internetFacing"] ?? r["internet_facing"];
  return {
    name,
    owner: str(r["owner"]),
    dataClasses: strList(r["dataClasses"] ?? r["data_classes"]),
    recordCount:
      typeof recordRaw === "number" && Number.isFinite(recordRaw)
        ? recordRaw
        : null,
    internetFacing: typeof internetRaw === "boolean" ? internetRaw : null,
    closureDate:
      str(r["closureDate"]) ??
      str(r["closure_date"]) ??
      str(r["migrationDate"]),
    compensatingControls: strList(
      r["compensatingControls"] ?? r["compensating_controls"],
    ),
    missing,
  };
}

function parseFinding(raw: unknown): VulnFinding | null {
  const r = asRecord(raw);
  const system = str(r["system"]);
  const cve = str(r["cve"]) ?? str(r["id"]);
  if (!system || !cve) return null;
  const kev = r["knownExploited"] ?? r["known_exploited"];
  return {
    system,
    cve,
    severity: str(r["severity"])?.toLowerCase() ?? null,
    knownExploited: typeof kev === "boolean" ? kev : null,
    knownExploitedDate:
      str(r["knownExploitedDate"]) ?? str(r["known_exploited_date"]),
    reportedDate: str(r["reportedDate"]) ?? str(r["reported_date"]),
    patchedDate: str(r["patchedDate"]) ?? str(r["patched_date"]),
    status: str(r["status"])?.toLowerCase() ?? null,
  };
}

function parseAssurance(raw: unknown): Assurance | null {
  const r = asRecord(raw);
  const system = str(r["system"]) ?? str(r["name"]);
  if (!system) return null;
  return {
    system,
    lastVulnScan: str(r["lastVulnScan"]) ?? str(r["last_vuln_scan"]),
    lastPentest: str(r["lastPentest"]) ?? str(r["last_pentest"]),
    detectionSource: str(r["detectionSource"]) ?? str(r["detection_source"]),
    present: true,
  };
}

function parseDecision(raw: unknown): DecisionRecord | null {
  const r = asRecord(raw);
  const system = str(r["system"]) ?? str(r["name"]);
  if (!system) return null;
  return {
    system,
    decision: str(r["decision"]),
    signer: str(r["signer"]),
    date: str(r["date"]),
    rationale: str(r["rationale"]),
  };
}

function mergeInto(estate: Estate, doc: unknown): void {
  const r = asRecord(doc);
  const systems = (r["systems"] ?? r["inventory"]) as unknown;
  if (Array.isArray(systems)) {
    for (const item of systems) {
      const parsed = parseSystem(item);
      if (parsed) estate.systems.push(parsed);
    }
  }
  if (Array.isArray(r["findings"])) {
    for (const item of r["findings"]) {
      const parsed = parseFinding(item);
      if (parsed) estate.findings.push(parsed);
    }
  }
  const assurance = (r["assurance"] ?? r["assuranceRecords"]) as unknown;
  if (Array.isArray(assurance)) {
    for (const item of assurance) {
      const parsed = parseAssurance(item);
      if (parsed) estate.assurance.push(parsed);
    }
  }
  const decisions = (r["decisions"] ?? r["decisionRecords"]) as unknown;
  if (Array.isArray(decisions)) {
    for (const item of decisions) {
      const parsed = parseDecision(item);
      if (parsed) estate.decisions.push(parsed);
    }
  }
  // Bare arrays are accepted when the file name says what they hold;
  // the caller tags them before merging, so nothing to do here.
}

const KNOWN_FILES = [
  "inventory.json",
  "findings.json",
  "assurance.json",
  "decisions.json",
  "legacygate.json",
];

function expandPaths(paths: string[]): string[] {
  const files: string[] = [];
  for (const path of paths) {
    if (!existsSync(path)) {
      files.push(path);
      continue;
    }
    if (statSync(path).isDirectory()) {
      const entries = readdirSync(path).sort();
      const known = entries.filter((e) => KNOWN_FILES.includes(e));
      const chosen =
        known.length > 0 ? known : entries.filter((e) => e.endsWith(".json"));
      for (const entry of chosen) files.push(join(path, entry));
    } else {
      files.push(path);
    }
  }
  return files;
}

/** Wrap a bare top-level array using the file name as the section key. */
function tagBareArray(file: string, doc: unknown): unknown {
  if (!Array.isArray(doc)) return doc;
  const name = basename(file).toLowerCase();
  if (name.includes("finding")) return { findings: doc };
  if (name.includes("assurance")) return { assurance: doc };
  if (name.includes("decision")) return { decisions: doc };
  return { systems: doc };
}

export function loadEstate(paths: string[]): Estate {
  const estate: Estate = {
    systems: [],
    findings: [],
    assurance: [],
    decisions: [],
    secretPresence: 0,
    sourceFiles: [],
    loadErrors: [],
  };
  for (const file of expandPaths(paths)) {
    if (!existsSync(file)) {
      estate.loadErrors.push(`input not found: ${file}`);
      continue;
    }
    let doc: unknown;
    try {
      doc = JSON.parse(readFileSync(file, "utf8")) as unknown;
    } catch {
      estate.loadErrors.push(`input is not valid JSON: ${file}`);
      continue;
    }
    estate.sourceFiles.push(file);
    estate.secretPresence += countSecrets(doc);
    mergeInto(estate, tagBareArray(file, doc));
  }
  return estate;
}

export interface ValidationIssue {
  level: "error" | "warning";
  message: string;
}

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function checkDate(
  issues: ValidationIssue[],
  label: string,
  value: string | null,
): void {
  if (value !== null && !DATE_RE.test(value)) {
    issues.push({
      level: "error",
      message: `${label} must be YYYY-MM-DD, got "${value}"`,
    });
  }
}

export function validateEstate(estate: Estate): ValidationIssue[] {
  const issues: ValidationIssue[] = [];
  for (const error of estate.loadErrors) {
    issues.push({ level: "error", message: error });
  }
  if (estate.systems.length === 0) {
    issues.push({
      level: "error",
      message: "no systems found in inventory input",
    });
  }
  const names = new Set<string>();
  for (const system of estate.systems) {
    if (names.has(system.name)) {
      issues.push({
        level: "warning",
        message: `duplicate system name: ${system.name}`,
      });
    }
    names.add(system.name);
    checkDate(issues, `${system.name}.closureDate`, system.closureDate);
    if (system.missing.length > 0) {
      issues.push({
        level: "warning",
        message: `${system.name} is missing field(s): ${system.missing.join(", ")} (reported as UNKNOWN)`,
      });
    }
  }
  for (const finding of estate.findings) {
    if (!names.has(finding.system)) {
      issues.push({
        level: "warning",
        message: `finding ${finding.cve} names unknown system "${finding.system}"`,
      });
    }
    checkDate(issues, `${finding.cve}.reportedDate`, finding.reportedDate);
    checkDate(issues, `${finding.cve}.patchedDate`, finding.patchedDate);
    checkDate(
      issues,
      `${finding.cve}.knownExploitedDate`,
      finding.knownExploitedDate,
    );
    if (finding.knownExploited === null) {
      issues.push({
        level: "warning",
        message: `${finding.cve} on ${finding.system} has no knownExploited flag (UNKNOWN, never assumed false)`,
      });
    }
  }
  for (const record of estate.assurance) {
    checkDate(issues, `${record.system}.lastVulnScan`, record.lastVulnScan);
    checkDate(issues, `${record.system}.lastPentest`, record.lastPentest);
  }
  for (const decision of estate.decisions) {
    checkDate(issues, `${decision.system} decision date`, decision.date);
  }
  return issues;
}

export function parseDay(value: string | null): number | null {
  if (!value || !DATE_RE.test(value)) return null;
  const ms = Date.parse(`${value}T00:00:00Z`);
  return Number.isNaN(ms) ? null : Math.floor(ms / 86400000);
}

export function todayDay(today: string | null): number {
  const parsed = parseDay(today);
  if (parsed !== null) return parsed;
  const now = new Date();
  return Math.floor(
    Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()) /
      86400000,
  );
}
