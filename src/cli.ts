#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadEstate, validateEstate } from "./estate.js";
import {
  analyze,
  diffAgainstBaseline,
  DEFAULT_CONFIG,
  type GateConfig,
  type Verdict,
} from "./rules.js";
import {
  renderInventory,
  renderJson,
  renderPlaybook,
  renderSarif,
  renderScan,
  renderSummary,
} from "./render.js";

const HELP = `legacygate - is your legacy estate measured, or just old?

Usage:
  legacygate scan <dir|files...> [--today YYYY-MM-DD] [--json]
      [--sarif <file>] [--summary <file>] [--fail-on exposed|review|never]
      [--kev-sla-days N] [--patch-sla-days N] [--scan-max-age-days N]
      [--pentest-max-age-days N]
  legacygate inventory <dir|files...> [--today YYYY-MM-DD]
  legacygate explain <system> <dir|files...> [--today YYYY-MM-DD]
  legacygate diff --baseline <scan.json> <dir|files...> [--today YYYY-MM-DD]
  legacygate validate <dir|files...>
  legacygate init [dir]
  legacygate playbook [<dir|files...>] [--today YYYY-MM-DD]

Input is JSON you supply: inventory, findings, assurance and disclosure
decision records (see docs/input-format.md). Fully offline; no credentials;
secret values in the input are counted, never printed.

Verdicts: EXPOSED (known-exploited flaw past SLA on an internet-facing or
customer-data system), REVIEW (gaps or unknowns; never guessed safe),
CONTAINED. Exit codes: 0 contained, 1 exposed, 2 review, unless --fail-on
says otherwise. Defaults: known-exploited SLA 14 days, other critical/high
30 days, vulnerability scan at most 90 days old, pentest at most 365 days.
`;

interface Options {
  positional: string[];
  today: string | null;
  json: boolean;
  sarif: string | null;
  summary: string | null;
  baseline: string | null;
  failOn: string;
  config: GateConfig;
}

function parseArgs(argv: string[]): Options {
  const options: Options = {
    positional: [],
    today: null,
    json: false,
    sarif: null,
    summary: null,
    baseline: null,
    failOn: "review",
    config: { ...DEFAULT_CONFIG },
  };
  const numberFlags: Record<string, keyof GateConfig> = {
    "--kev-sla-days": "kevSlaDays",
    "--patch-sla-days": "patchSlaDays",
    "--scan-max-age-days": "scanMaxAgeDays",
    "--pentest-max-age-days": "pentestMaxAgeDays",
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] as string;
    const next = argv[i + 1];
    if (arg === "--today" && next) {
      options.today = next;
      i += 1;
    } else if (arg === "--json") {
      options.json = true;
    } else if (arg === "--sarif" && next) {
      options.sarif = next;
      i += 1;
    } else if (arg === "--summary" && next) {
      options.summary = next;
      i += 1;
    } else if (arg === "--baseline" && next) {
      options.baseline = next;
      i += 1;
    } else if (arg === "--fail-on" && next) {
      options.failOn = next;
      i += 1;
    } else if (arg in numberFlags && next) {
      const value = Number.parseInt(next, 10);
      if (Number.isFinite(value) && value >= 0) {
        options.config[numberFlags[arg] as keyof GateConfig] = value;
      }
      i += 1;
    } else {
      options.positional.push(arg);
    }
  }
  return options;
}

function exitFor(verdict: Verdict, failOn: string): number {
  if (failOn === "never") return 0;
  if (verdict === "EXPOSED") return 1;
  if (verdict === "REVIEW") return failOn === "exposed" ? 0 : 2;
  return 0;
}

const SCAFFOLD: Record<string, unknown> = {
  "inventory.json": {
    systems: [
      {
        name: "example-legacy-app",
        owner: "platform-team",
        dataClasses: ["customer-contact"],
        recordCount: 12000,
        internetFacing: false,
        closureDate: "2027-06-30",
        compensatingControls: ["network-segmentation"],
      },
    ],
  },
  "findings.json": {
    findings: [
      {
        system: "example-legacy-app",
        cve: "CVE-0000-0000",
        severity: "high",
        knownExploited: false,
        knownExploitedDate: null,
        reportedDate: "2026-12-01",
        patchedDate: "2026-12-10",
        status: "patched",
      },
    ],
  },
  "assurance.json": {
    assurance: [
      {
        system: "example-legacy-app",
        lastVulnScan: "2026-12-01",
        lastPentest: "2026-06-01",
        detectionSource: "internal-monitoring",
      },
    ],
  },
  "decisions.json": {
    decisions: [
      {
        system: "example-legacy-app",
        decision: "notify-if-customer-data-taken",
        signer: "ciso-office",
        date: "2026-12-01",
        rationale:
          "Signed rule written before any incident; review after each scan.",
      },
    ],
  },
};

function runInit(dir: string): number {
  mkdirSync(dir, { recursive: true });
  for (const [name, doc] of Object.entries(SCAFFOLD)) {
    const target = join(dir, name);
    if (existsSync(target)) {
      console.log(`keep existing ${target}`);
    } else {
      writeFileSync(target, `${JSON.stringify(doc, null, 2)}\n`);
      console.log(`wrote ${target}`);
    }
  }
  console.log(
    "next: edit the four files, then run: legacygate validate " + dir,
  );
  console.log("then: legacygate scan " + dir);
  return 0;
}

function main(argv: string[]): number {
  const [command, ...rest] = argv;
  if (
    !command ||
    command === "--help" ||
    command === "-h" ||
    command === "help"
  ) {
    console.log(HELP);
    return command ? 0 : 2;
  }
  const options = parseArgs(rest);

  if (command === "init") {
    return runInit(options.positional[0] ?? "legacygate-input");
  }

  if (command === "playbook" && options.positional.length === 0) {
    const empty = analyze(loadEstate([]), options.today, options.config);
    console.log(renderPlaybook({ ...empty, systems: [], verdict: "REVIEW" }));
    return 0;
  }

  if (options.positional.length === 0 && command !== "explain") {
    console.error(
      `legacygate ${command}: give a directory or JSON files (try: legacygate init)`,
    );
    return 2;
  }

  if (command === "explain") {
    const [systemName, ...paths] = options.positional;
    if (!systemName || paths.length === 0) {
      console.error("usage: legacygate explain <system> <dir|files...>");
      return 2;
    }
    const estate = loadEstate(paths);
    const result = analyze(estate, options.today, options.config);
    const system = result.systems.find((s) => s.name === systemName);
    if (!system) {
      console.error(
        `no system named "${systemName}" in the input (have: ${result.systems.map((s) => s.name).join(", ") || "none"})`,
      );
      return 2;
    }
    console.log(`legacygate explain - ${system.name} [${system.verdict}]`);
    console.log(
      `owner: ${system.owner ?? "NONE"}  closure: ${system.closureDate ?? "NONE"}  data: ${system.dataClasses.join(", ") || "UNKNOWN"}  records: ${system.recordCount ?? "UNKNOWN"}`,
    );
    for (const h of system.hits) {
      console.log(`  [${h.level}] ${h.code}: ${h.message}`);
    }
    console.log(
      system.verdict === "CONTAINED"
        ? "why contained: every check above passed on the data supplied; that is only as good as the input."
        : "why not contained: each line above is a gap or an unknown; unknowns are never guessed safe.",
    );
    return exitFor(system.verdict, options.failOn);
  }

  const estate = loadEstate(options.positional);
  const result = analyze(estate, options.today, options.config);

  switch (command) {
    case "scan": {
      if (options.sarif)
        writeFileSync(options.sarif, `${renderSarif(result)}\n`);
      if (options.summary)
        writeFileSync(options.summary, `${renderSummary(result)}\n`);
      console.log(options.json ? renderJson(result) : renderScan(result));
      return exitFor(result.verdict, options.failOn);
    }
    case "inventory": {
      console.log(renderInventory(estate, result, options.today));
      return 0;
    }
    case "validate": {
      const issues = validateEstate(estate);
      if (issues.length === 0) {
        console.log(
          `validate: OK (${estate.systems.length} system(s), no schema issues)`,
        );
        return 0;
      }
      for (const issue of issues) {
        console.log(`[${issue.level}] ${issue.message}`);
      }
      const errors = issues.filter((i) => i.level === "error").length;
      console.log(
        `validate: ${errors} error(s), ${issues.length - errors} warning(s)`,
      );
      return errors > 0 ? 2 : 0;
    }
    case "diff": {
      if (!options.baseline) {
        console.error(
          "usage: legacygate diff --baseline <scan.json> <dir|files...>",
        );
        return 2;
      }
      let baseline: unknown;
      try {
        baseline = JSON.parse(
          readFileSync(options.baseline, "utf8"),
        ) as unknown;
      } catch {
        console.error(`baseline is not readable JSON: ${options.baseline}`);
        return 2;
      }
      const diff = diffAgainstBaseline(result, baseline);
      console.log("legacygate diff - against baseline");
      for (const line of diff.lines) console.log(line);
      console.log(diff.regressed ? "diff: REGRESSION" : "diff: no regression");
      return diff.regressed ? 1 : 0;
    }
    case "playbook": {
      console.log(renderPlaybook(result));
      return 0;
    }
    default:
      console.error(`unknown command: ${command}\n\n${HELP}`);
      return 2;
  }
}

process.exitCode = main(process.argv.slice(2));
