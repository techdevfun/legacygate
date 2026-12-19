# legacygate

"Being migrated" is where patching goes to wait. legacygate measures the
legacy estate you describe in JSON - owner, closure date, overdue
known-exploited flaws, scan and pentest freshness, signed disclosure
decisions - and gates CI on the answer, fully offline.

![legacygate demo](demo/legacygate-demo.gif)

## The pattern this is built for

In December 2026 the UK Information Commission reprimanded HM Revenue and
Customs over a 2023 breach of a legacy data centre (GOV.UK, 18 December
2026; The Record, 18 December 2026). Attackers exploited CVE-2017-10271,
an Oracle WebLogic flaw reported to HMRC in March 2023, between September
and October 2023, and took about 8.5 million customer contact records.
HMRC did not detect the intrusion itself; the National Cyber Security
Centre alerted it in January 2024. HMRC says no tax accounts were
accessed and it has found no evidence of fraud or financial loss, and it
will not contact the 8.5 million people; the regulator did not find that
individual notification was legally required. The legacy data centre is
planned to close by the end of 2028. Reporting on the case also noted no
vulnerability scan or penetration test before the intrusion.

None of that needed a new scanner. It needed someone to measure, before
the incident: which legacy systems still hold customer data, who owns
them, when they close, how long a known-exploited flaw has been open,
when they were last scanned and tested, and who signs the notify-or-not
call. That measurement is the whole of this tool.

## Verdicts

| Verdict | Meaning | Exit |
|---|---|---|
| EXPOSED | A known-exploited flaw is unpatched past its SLA (default 14 days) on an internet-facing or customer-data system | 1 |
| REVIEW | Gaps or unknowns: no owner, no closure date, overdue scan, no pentest, unsigned decision, missing fields | 2 |
| CONTAINED | Every check passes on the data supplied | 0 |

Unknown is never guessed safe. A missing `knownExploited` flag, a missing
assurance record or a missing `internetFacing` field is REVIEW, with the
unknown named. So is messy input: an entry missing its identifying fields,
a finding, assurance or decision record naming a system that is not in
the inventory (a typo does not quietly drop a known-exploited flaw), a
whole input section that was not supplied (`findings not supplied` is not
the same as supplied and empty), duplicate system names, duplicate
assurance records (every record is checked, so a stale one cannot hide
behind a fresh one), a date that is not a real calendar date
(`2027-02-30`), a scan, pentest, decision, report or patch date in the
future, a patch dated before the report, a `patched` status with no
patched date, and an unpatched finding whose severity is missing or not
one of critical, high, medium, low or none. All of these surface in
`scan` itself, not only in `validate`. `--fail-on exposed|review|never`
sets the gate; the default is `review`.

Severity policy, stated plainly: known-exploited flaws gate at the
known-exploited SLA and critical/high findings at the patch SLA. Medium,
low and none findings carry no patch SLA; they are still listed as
`OPEN_FINDING` info lines so a CONTAINED verdict never hides an open
finding, and an unpatched finding with no compensating controls recorded
is REVIEW at any severity.

## Commands

| Command | What it answers |
|---|---|
| `scan <dir\|files>` | Verdict per system, with `--json`, `--sarif <file>`, `--summary <file>` |
| `inventory <dir\|files>` | Who holds what, what is still open, exposure days per finding |
| `explain <system> <dir\|files>` | Why one system got its verdict, line by line |
| `diff --baseline <scan.json> <dir\|files>` | Did anything regress since the baseline? Exit 1 if yes |
| `validate <dir\|files>` | Schema check with UNKNOWN warnings before you trust a scan |
| `init [dir]` | Scaffold the four input files |
| `playbook [<dir\|files>]` | First hour and first week, ordered |

Exposure days run from the reported date to the patch date, or to today
when unpatched. `--today YYYY-MM-DD` pins today so runs are reproducible.
SLAs and freshness limits are flags with stated defaults (known-exploited
14 days, other critical/high 30 days, scan 90 days, pentest 365 days);
see [docs/input-format.md](docs/input-format.md). Flags are validated:
every command accepts `--help`/`-h`, and an unknown flag, a `--today`
that is not a real calendar date, a `--fail-on` outside
exposed/review/never, or an SLA that is not a non-negative integer is a
clear error with exit 2, never a silent fallback to a default.

## Install (from source)

The npm package is not published yet, so install from source:

```bash
git clone https://github.com/techdevfun/legacygate.git
cd legacygate
npm ci && npm run build
```

Node 20 or newer. Zero runtime dependencies.

## Try it in one minute

The examples are synthetic. One is shaped like the incident above
(invented names and dates, no real organisation data):

```bash
node dist/cli.js scan examples/hmrc-shape --today 2026-12-19  # EXPOSED, exit 1
node dist/cli.js scan examples/clean --today 2026-12-19       # CONTAINED, exit 0
node dist/cli.js explain legacy-contact-centre examples/hmrc-shape --today 2026-12-19
node dist/cli.js init my-estate && node dist/cli.js validate my-estate
```

## GitHub Action

```yaml
name: legacy-gate
on: [pull_request]
permissions:
  contents: read
jobs:
  legacygate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: techdevfun/legacygate@v0.1.0
        with:
          path: legacy
          fail-on: review
```

The action writes a markdown table to the step summary and can emit SARIF
for code scanning via the `sarif` input. Keep the four JSON files in the
repo next to the code that owns the estate, and every change to owner,
closure date or findings goes through review like any other change.

## Where the alternatives are stronger

Trivy and Grype find the CVEs in your images and filesystems against a
live vulnerability database; legacygate finds none - it only ages the
findings you hand it, so keep them. Checkov covers infrastructure-as-code
policy across cloud resources; legacygate knows nothing about your
Terraform. GRC and compliance platforms (Vanta, Drata and similar) run
continuous evidence collection, asset inventory and audit workflows
across hundreds of integrations; legacygate is one offline gate over four
JSON files, with no integrations at all. It is also installed from source
for now, which is more friction than a published package. What none of
those answer in one CI step is the legacy question: owner, closure date,
known-exploited age, scan and pentest freshness, and a signed
notify-or-not rule, per system, with unknowns called out instead of
averaged away.

## Honest limits

- It measures only the JSON you supply. It never connects to a system,
  runs a scan, or verifies that an owner, date or patch is real. A tidy
  inventory of a messy estate reports CONTAINED. What it does catch is
  messy data inside the files: malformed or orphaned entries, missing
  sections, duplicates, impossible or future dates and unknown
  severities all gate as REVIEW instead of being dropped. A system left
  out of the inventory entirely is still invisible; no tool can measure
  what it was never told about.
- Known-exploited status comes from your findings file. legacygate does
  not fetch CISA KEV or any feed; wire your scanner output into
  `findings.json` and keep it current, or the gate ages stale data.
- Customer-data detection matches labels (customer, client, personal,
  contact, taxpayer, patient, account). A data class named anything else
  is treated as non-customer data, so name classes plainly.
- Secret-like values in the input are counted, never printed, in every
  output format (text, JSON, SARIF, summary, inventory, explain and
  validate). Key matching splits camelCase and separators, so
  `clientSecret`, `api_token`, `accessToken`, `aws_secret_access_key`
  and `credentials` all count. The input file itself should still be
  treated as sensitive: it maps your weakest systems.
- One verdict per system, no scoring model. A system one day past a scan
  limit and a system never scanned are both REVIEW; the finding text
  carries the difference.

## Roadmap

- Publish to npm once the release channel is ready.
- Importers that turn scanner JSON (Trivy, Grype) into `findings.json`.
- Optional KEV list file input, still offline, supplied by the user.

## License

MIT. See [LICENSE](LICENSE).
