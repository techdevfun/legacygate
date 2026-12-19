import type { Estate } from "./estate.js";
import { exposureDays, isPatched, type ScanResult } from "./rules.js";
import { todayDay } from "./estate.js";

export function renderScan(result: ScanResult): string {
  const lines: string[] = [
    `legacygate scan - legacy exposure gate (today: ${result.today})`,
    "",
  ];
  for (const system of result.systems) {
    const surface =
      system.internetFacing === null
        ? "internet-facing: UNKNOWN"
        : system.internetFacing
          ? "internet-facing: yes"
          : "internet-facing: no";
    const records =
      system.recordCount === null
        ? "records: UNKNOWN"
        : `records: ${system.recordCount}`;
    lines.push(
      `${system.name}  [${system.verdict}]  owner: ${system.owner ?? "NONE"}  closure: ${system.closureDate ?? "NONE"}  ${surface}  ${records}`,
    );
    for (const h of system.hits) {
      lines.push(`  [${h.level}] ${h.code}: ${h.message}`);
    }
    lines.push("");
  }
  for (const h of result.hits.filter((entry) => entry.system === "(input)")) {
    lines.push(`  [${h.level}] ${h.code}: ${h.message}`);
  }
  lines.push(`verdict: ${result.verdict}`);
  if (result.verdict === "EXPOSED") {
    lines.push(
      "next: patch or isolate the exposed system now, then run: legacygate playbook",
    );
  } else if (result.verdict === "REVIEW") {
    lines.push("next: close the REVIEW gaps above; unknown is not safe");
  } else {
    lines.push(
      "next: keep the scan and pentest cadence; re-run on every inventory change",
    );
  }
  return lines.join("\n");
}

export function renderJson(result: ScanResult): string {
  return JSON.stringify(
    {
      tool: "legacygate",
      today: result.today,
      verdict: result.verdict,
      secretPresence: result.secretPresence,
      systems: result.systems.map((s) => ({
        name: s.name,
        verdict: s.verdict,
        owner: s.owner,
        closureDate: s.closureDate,
        internetFacing: s.internetFacing,
        recordCount: s.recordCount,
        dataClasses: s.dataClasses,
        hits: s.hits,
      })),
      inputHits: result.hits.filter((h) => h.system === "(input)"),
    },
    null,
    2,
  );
}

const SARIF_LEVEL: Record<string, string> = {
  exposed: "error",
  review: "warning",
  info: "note",
};

export function renderSarif(result: ScanResult): string {
  const rules = [...new Map(result.hits.map((h) => [h.code, h])).values()].map(
    (h) => ({
      id: h.code,
      name: h.code,
      shortDescription: { text: h.code.replace(/_/g, " ").toLowerCase() },
      fullDescription: { text: h.message },
      defaultConfiguration: { level: SARIF_LEVEL[h.level] ?? "warning" },
    }),
  );
  const results = result.hits
    .filter((h) => h.level !== "info")
    .map((h) => ({
      ruleId: h.code,
      level: SARIF_LEVEL[h.level] ?? "warning",
      message: { text: `${h.system}: ${h.message}` },
      locations: [
        {
          logicalLocations: [{ name: h.system, kind: "resource" }],
        },
      ],
    }));
  return JSON.stringify(
    {
      version: "2.1.0",
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      runs: [
        {
          tool: {
            driver: {
              name: "legacygate",
              informationUri: "https://github.com/techdevfun/legacygate",
              version: "0.1.0",
              rules,
            },
          },
          results,
        },
      ],
    },
    null,
    2,
  );
}

export function renderSummary(result: ScanResult): string {
  const lines = [
    "## legacygate",
    "",
    `Verdict: **${result.verdict}** (today: ${result.today})`,
    "",
    "| System | Verdict | Owner | Closure | Findings |",
    "|---|---|---|---|---|",
  ];
  for (const system of result.systems) {
    const codes = system.hits
      .filter((h) => h.level !== "info")
      .map((h) => h.code)
      .join(", ");
    lines.push(
      `| ${system.name} | ${system.verdict} | ${system.owner ?? "NONE"} | ${system.closureDate ?? "NONE"} | ${codes || "none"} |`,
    );
  }
  const inputHits = result.hits.filter(
    (h) => h.system === "(input)" && h.level !== "info",
  );
  if (inputHits.length > 0) {
    lines.push("", "Input findings (not tied to one system):", "");
    for (const h of inputHits) {
      lines.push(`- ${h.code}: ${h.message}`);
    }
  }
  lines.push(
    "",
    "Legacy is not low risk. It is unmeasured risk until this gate says otherwise.",
  );
  return lines.join("\n");
}

export function renderInventory(
  estate: Estate,
  result: ScanResult,
  todayInput: string | null,
): string {
  const today = todayDay(todayInput);
  const lines = [
    "legacygate inventory - who holds what, and what is still open",
    "",
  ];
  for (const system of result.systems) {
    lines.push(`${system.name} [${system.verdict}]`);
    lines.push(
      `  owner: ${system.owner ?? "NONE"}  closure: ${system.closureDate ?? "NONE"}  data: ${system.dataClasses.join(", ") || "UNKNOWN"}  records: ${system.recordCount ?? "UNKNOWN"}`,
    );
    const findings = estate.findings.filter((f) => f.system === system.name);
    if (findings.length === 0) lines.push("  findings: none recorded");
    for (const finding of findings) {
      const days = exposureDays(finding, today);
      lines.push(
        `  ${finding.cve} severity=${finding.severity ?? "UNKNOWN"} known-exploited=${finding.knownExploited === null ? "UNKNOWN" : String(finding.knownExploited)} status=${isPatched(finding) ? "patched" : "open"} exposure-days=${days === null ? "UNKNOWN" : days}`,
      );
    }
    const records = estate.assurance.filter((a) => a.system === system.name);
    if (records.length === 0) {
      lines.push("  assurance: NO RECORD (scan and pentest UNKNOWN)");
    }
    for (const assurance of records) {
      lines.push(
        `  last scan: ${assurance.lastVulnScan ?? "NEVER"}  last pentest: ${assurance.lastPentest ?? "NEVER"}  detection: ${assurance.detectionSource ?? "UNKNOWN"}`,
      );
    }
    lines.push("");
  }
  const inputHits = result.hits.filter(
    (h) => h.system === "(input)" && h.level !== "info",
  );
  if (inputHits.length > 0) {
    lines.push("input findings (not tied to one system):");
    for (const h of inputHits) {
      lines.push(`  [${h.level}] ${h.code}: ${h.message}`);
    }
  }
  return lines.join("\n").trimEnd();
}

export function renderPlaybook(result: ScanResult): string {
  const lines = [
    "legacygate playbook - the first hour and the first week",
    "",
    "First hour:",
    "1. Patch every known-exploited flaw past its SLA, or isolate the system",
    "   from the internet and from customer data until you can. Age is not a",
    "   compensating control.",
    "2. Name an owner for every system that has none. No owner, no patch clock.",
    "3. Freeze new data into systems with no closure date.",
    "",
    "First week:",
    "4. Give every legacy system a closure or migration date, or record why",
    "   it stays and what compensating controls run meanwhile.",
    "5. Run a vulnerability scan and book a penetration test for any system",
    "   with no dates recorded. Unmeasured is not low risk.",
    "6. Write the notify-or-not decision rule now: who signs, on what",
    "   evidence, within what time. Sign it before an incident, not during.",
    "7. Re-run legacygate scan in CI on every inventory change and diff",
    "   against the last baseline so regressions fail the build.",
    "",
  ];
  const exposed = result.systems.filter((s) => s.verdict === "EXPOSED");
  if (exposed.length > 0) {
    lines.push(`Act first on: ${exposed.map((s) => s.name).join(", ")}`);
  }
  const inputHits = result.hits.filter(
    (h) => h.system === "(input)" && h.level !== "info",
  );
  if (inputHits.length > 0) {
    lines.push("Fix the input first; unmeasured data gates as REVIEW:");
    for (const h of inputHits) {
      lines.push(`- ${h.code}: ${h.message}`);
    }
  }
  lines.push(`Current verdict: ${result.verdict}`);
  return lines.join("\n");
}
