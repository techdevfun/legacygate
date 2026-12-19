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

export type SectionName = "inventory" | "findings" | "assurance" | "decisions";

export const SECTION_NAMES: SectionName[] = [
  "inventory",
  "findings",
  "assurance",
  "decisions",
];

export interface Estate {
  systems: LegacySystem[];
  findings: VulnFinding[];
  assurance: Assurance[];
  decisions: DecisionRecord[];
  /** Count of secret-like values seen in input. Values are never kept. */
  secretPresence: number;
  sourceFiles: string[];
  loadErrors: string[];
  /**
   * Entries or sections the parser could not measure (malformed entry,
   * section that is not an array, unknown top-level key). These surface
   * as REVIEW hits in scan; dropped data is never silently ignored.
   * Messages name the section and index only, never entry values.
   */
  inputIssues: string[];
  /** Which of the four input sections were supplied at all. */
  sectionsPresent: Record<SectionName, boolean>;
}

/**
 * Secret-like key detection. The key is split into words (camelCase and
 * separators), so clientSecret, api_token, accessToken,
 * aws_secret_access_key and credentials all match, while a word like
 * "secretary" does not. Values are counted, never kept or printed.
 */
const SECRET_WORDS = new Set([
  "password",
  "passwd",
  "pwd",
  "secret",
  "token",
  "credential",
  "credentials",
  "authorization",
  "bearer",
  "cookie",
]);
const SECRET_JOINED = new Set([
  "apikey",
  "accesskey",
  "privatekey",
  "secretkey",
  "clientsecret",
  "accesstoken",
  "refreshtoken",
  "authtoken",
]);

function isSecretKey(key: string): boolean {
  const words = key
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((word) => word.length > 0);
  if (words.some((word) => SECRET_WORDS.has(word))) return true;
  return SECRET_JOINED.has(words.join(""));
}

function countSecrets(value: unknown): number {
  if (Array.isArray(value)) {
    return value.reduce((sum, item) => sum + countSecrets(item), 0);
  }
  if (value && typeof value === "object") {
    let total = 0;
    for (const [key, inner] of Object.entries(
      value as Record<string, unknown>,
    )) {
      const present =
        (typeof inner === "string" && inner.length > 0) ||
        typeof inner === "number" ||
        (inner !== null &&
          typeof inner === "object" &&
          Object.keys(inner as Record<string, unknown>).length > 0);
      if (isSecretKey(key) && present) {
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
      typeof recordRaw === "number" &&
      Number.isFinite(recordRaw) &&
      recordRaw >= 0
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

const SECTION_KEYS: Record<SectionName, string[]> = {
  inventory: ["systems", "inventory"],
  findings: ["findings"],
  assurance: ["assurance", "assuranceRecords"],
  decisions: ["decisions", "decisionRecords"],
};

const KNOWN_TOP_KEYS = new Set(Object.values(SECTION_KEYS).flat());

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Merge one document into the estate. Nothing is dropped silently:
 * a section that is not an array, an entry that is not an object, an
 * entry missing its identifying fields, and an unknown top-level key
 * (a likely typo for a section name) all become inputIssues, which
 * scan surfaces as REVIEW. Issue text names section, index and file
 * only, never entry values, so secret values cannot leak through it.
 */
function mergeInto(estate: Estate, doc: unknown, file: string): void {
  if (!isPlainRecord(doc)) {
    estate.inputIssues.push(
      `${file}: top-level JSON is not an object or array; nothing was measured from it`,
    );
    return;
  }
  for (const key of Object.keys(doc)) {
    if (!KNOWN_TOP_KEYS.has(key)) {
      estate.inputIssues.push(
        `${file}: unknown top-level key "${key}" was not measured (known keys: systems, findings, assurance, decisions); a typo here hides a whole section`,
      );
    }
  }
  const mergeSection = <T>(
    section: SectionName,
    parse: (raw: unknown) => T | null,
    missingFields: (raw: Record<string, unknown>) => string[],
    push: (item: T) => void,
  ): void => {
    const key = SECTION_KEYS[section].find((k) => k in doc);
    if (key === undefined) return;
    estate.sectionsPresent[section] = true;
    const value = doc[key];
    if (!Array.isArray(value)) {
      estate.inputIssues.push(
        `${file}: "${key}" section is not an array; its entries were not measured`,
      );
      return;
    }
    value.forEach((item, index) => {
      if (!isPlainRecord(item)) {
        estate.inputIssues.push(
          `${file}: ${key}[${index}] is not an object; the entry was not measured`,
        );
        return;
      }
      const parsed = parse(item);
      if (parsed === null) {
        estate.inputIssues.push(
          `${file}: ${key}[${index}] is missing ${missingFields(item).join(" and ")}; the entry was not measured`,
        );
        return;
      }
      push(parsed);
    });
  };
  mergeSection(
    "inventory",
    parseSystem,
    () => ["a system name"],
    (item) => estate.systems.push(item),
  );
  mergeSection(
    "findings",
    parseFinding,
    (raw) => {
      const missing: string[] = [];
      if (!str(raw["system"])) missing.push("system");
      if (!str(raw["cve"]) && !str(raw["id"])) missing.push("cve");
      return missing.length > 0 ? missing : ["system or cve"];
    },
    (item) => estate.findings.push(item),
  );
  mergeSection(
    "assurance",
    parseAssurance,
    () => ["a system name"],
    (item) => estate.assurance.push(item),
  );
  mergeSection(
    "decisions",
    parseDecision,
    () => ["a system name"],
    (item) => estate.decisions.push(item),
  );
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
    inputIssues: [],
    sectionsPresent: {
      inventory: false,
      findings: false,
      assurance: false,
      decisions: false,
    },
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
    mergeInto(estate, tagBareArray(file, doc), file);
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
  if (value !== null && parseDay(value) === null) {
    issues.push({
      level: "error",
      message: `${label} must be a real calendar date YYYY-MM-DD, got "${value}"`,
    });
  }
}

const KNOWN_SEVERITIES = new Set(["critical", "high", "medium", "low", "none"]);

export function validateEstate(
  estate: Estate,
  todayInput: string | null = null,
): ValidationIssue[] {
  const issues: ValidationIssue[] = [];
  const warn = (message: string): void => {
    issues.push({ level: "warning", message });
  };
  for (const error of estate.loadErrors) {
    issues.push({ level: "error", message: error });
  }
  for (const issue of estate.inputIssues) {
    issues.push({ level: "error", message: issue });
  }
  for (const section of SECTION_NAMES) {
    if (!estate.sectionsPresent[section]) {
      warn(
        `${section} section not supplied; scan reports it as UNKNOWN, not as empty (supply an empty array if there is genuinely nothing)`,
      );
    }
  }
  if (estate.secretPresence > 0) {
    warn(
      `input carries ${estate.secretPresence} secret-like value(s) (SECRET_IN_INPUT); values are never printed, but treat the input file as a credential`,
    );
  }
  if (estate.systems.length === 0) {
    issues.push({
      level: "error",
      message: "no systems found in inventory input",
    });
  }
  // Future-date checks only run against an explicitly pinned today, so
  // validate stays reproducible and never depends on the wall clock.
  const today = todayInput === null ? null : parseDay(todayInput);
  const checkNotFuture = (label: string, value: string | null): void => {
    const day = parseDay(value);
    if (today !== null && day !== null && day > today) {
      warn(`${label} is in the future (${value}); scan reports REVIEW`);
    }
  };
  const names = new Set<string>();
  for (const system of estate.systems) {
    if (names.has(system.name)) {
      warn(
        `duplicate system name: ${system.name} (scan reports REVIEW; records cannot be matched unambiguously)`,
      );
    }
    names.add(system.name);
    checkDate(issues, `${system.name}.closureDate`, system.closureDate);
    if (system.missing.length > 0) {
      warn(
        `${system.name} is missing field(s): ${system.missing.join(", ")} (reported as UNKNOWN)`,
      );
    }
  }
  for (const finding of estate.findings) {
    if (!names.has(finding.system)) {
      warn(
        `finding ${finding.cve} names unknown system "${finding.system}" (orphan; scan reports REVIEW)`,
      );
    }
    checkDate(issues, `${finding.cve}.reportedDate`, finding.reportedDate);
    checkDate(issues, `${finding.cve}.patchedDate`, finding.patchedDate);
    checkDate(
      issues,
      `${finding.cve}.knownExploitedDate`,
      finding.knownExploitedDate,
    );
    checkNotFuture(`${finding.cve}.reportedDate`, finding.reportedDate);
    checkNotFuture(`${finding.cve}.patchedDate`, finding.patchedDate);
    checkNotFuture(
      `${finding.cve}.knownExploitedDate`,
      finding.knownExploitedDate,
    );
    if (finding.knownExploited === null) {
      warn(
        `${finding.cve} on ${finding.system} has no knownExploited flag (UNKNOWN, never assumed false)`,
      );
    }
    if (finding.severity === null || !KNOWN_SEVERITIES.has(finding.severity)) {
      warn(
        `${finding.cve} on ${finding.system} has unknown severity "${finding.severity ?? "missing"}" (expected critical, high, medium, low or none; unpatched it is REVIEW)`,
      );
    }
    const reported = parseDay(finding.reportedDate);
    const patched = parseDay(finding.patchedDate);
    if (reported !== null && patched !== null && patched < reported) {
      warn(
        `${finding.cve} on ${finding.system} was patched (${finding.patchedDate}) before it was reported (${finding.reportedDate}); scan reports REVIEW`,
      );
    }
    if (
      (finding.status === "patched" ||
        finding.status === "closed" ||
        finding.status === "fixed") &&
      finding.patchedDate === null
    ) {
      warn(
        `${finding.cve} on ${finding.system} has status "${finding.status}" but no patchedDate (UNKNOWN; scan reports REVIEW)`,
      );
    }
  }
  const assuranceBySystem = new Map<string, number>();
  for (const record of estate.assurance) {
    if (!names.has(record.system)) {
      warn(
        `assurance record names unknown system "${record.system}" (orphan; scan reports REVIEW)`,
      );
    }
    assuranceBySystem.set(
      record.system,
      (assuranceBySystem.get(record.system) ?? 0) + 1,
    );
    checkDate(issues, `${record.system}.lastVulnScan`, record.lastVulnScan);
    checkDate(issues, `${record.system}.lastPentest`, record.lastPentest);
    checkNotFuture(`${record.system}.lastVulnScan`, record.lastVulnScan);
    checkNotFuture(`${record.system}.lastPentest`, record.lastPentest);
  }
  for (const [system, count] of assuranceBySystem) {
    if (count > 1) {
      warn(
        `${count} assurance records for ${system}; scan checks every record and reports REVIEW instead of taking the first`,
      );
    }
  }
  for (const decision of estate.decisions) {
    if (!names.has(decision.system)) {
      warn(
        `decision record names unknown system "${decision.system}" (orphan; scan reports REVIEW)`,
      );
    }
    checkDate(issues, `${decision.system} decision date`, decision.date);
    checkNotFuture(`${decision.system} decision date`, decision.date);
  }
  return issues;
}

/**
 * Parse a YYYY-MM-DD date to a day number, or null. The date must be a
 * real calendar date: 2027-02-30 is null, not silently rolled into
 * March the way Date.parse would roll it.
 */
export function parseDay(value: string | null): number | null {
  if (!value || !DATE_RE.test(value)) return null;
  const year = Number(value.slice(0, 4));
  const month = Number(value.slice(5, 7));
  const day = Number(value.slice(8, 10));
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(0, 0, 0, 0);
  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day
  ) {
    return null;
  }
  return Math.floor(date.getTime() / 86400000);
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
