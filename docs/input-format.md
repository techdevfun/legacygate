# Input format

legacygate reads JSON you supply. Nothing is fetched, no credentials are
used, and the tool never connects to the systems it describes. Put four
files in one directory (or pass files explicitly, or one combined
`legacygate.json` with the same top-level keys). `legacygate init` writes
a starter set; `legacygate validate <dir>` checks the shape.

Dates are `YYYY-MM-DD` and must be real calendar dates: `2027-02-30` is
INVALID_DATE, not a date in March. A scan, pentest, decision, report or
patch date in the future (against `--today`, or the real today) is
FUTURE_DATE REVIEW; a future closure date is a plan and is fine. Missing
fields are reported as UNKNOWN and push the verdict to REVIEW. They are
never guessed safe.

All four sections must be supplied. A section that was not supplied at
all is SECTION_NOT_SUPPLIED REVIEW, because "not supplied" is not the
same as "supplied and empty"; pass an empty array when there is
genuinely nothing. Entries missing their identifying fields (a system
name, a finding's `system` or `cve`), entries that are not objects,
sections that are not arrays, and unknown top-level keys (a typo like
`findingz` hides a whole section) are INPUT_ERROR REVIEW in `scan`
itself, never dropped silently. A finding, assurance or decision record
naming a system that is not in the inventory is an orphan
(ORPHAN_FINDING, ORPHAN_ASSURANCE, ORPHAN_DECISION) and gates as REVIEW.
Duplicate system names are DUPLICATE_SYSTEM REVIEW, and duplicate
assurance records for one system are DUPLICATE_ASSURANCE REVIEW with
every record checked, so a stale record cannot hide behind a fresh
one.

## inventory.json

```json
{
  "systems": [
    {
      "name": "legacy-contact-centre",
      "owner": "platform-team",
      "dataClasses": ["customer-contact"],
      "recordCount": 8500000,
      "internetFacing": false,
      "closureDate": "2028-12-31",
      "compensatingControls": ["network-segmentation"]
    }
  ]
}
```

- `owner`: a named team or person. `null` or missing means NO_OWNER.
- `dataClasses`: free-form labels. Labels matching customer, client,
  personal, contact, taxpayer, patient or account count as customer data.
- `closureDate`: closure or migration date. Missing means the migration
  story has no date; a past date means the system outlived its plan.
- `internetFacing`: must be a boolean. Anything else is UNKNOWN.
- `recordCount`: must be a non-negative number. Missing or anything else
  is RECORD_COUNT_UNKNOWN REVIEW.

## findings.json

```json
{
  "findings": [
    {
      "system": "legacy-contact-centre",
      "cve": "CVE-2017-10271",
      "severity": "critical",
      "knownExploited": true,
      "knownExploitedDate": "2023-03-01",
      "reportedDate": "2023-03-01",
      "patchedDate": null,
      "status": "open"
    }
  ]
}
```

Exposure days run from `reportedDate` (falling back to
`knownExploitedDate`) to `patchedDate`, or to today when unpatched.
`--today YYYY-MM-DD` pins today for reproducible runs. A finding counts
as patched when `patchedDate` is set or `status` is patched, closed or
fixed. A missing `knownExploited` flag is UNKNOWN, never false.

- `severity`: one of critical, high, medium, low or none. An unpatched
  finding with a missing or unrecognised severity is SEVERITY_UNKNOWN
  REVIEW. Policy: known-exploited flaws gate at the known-exploited SLA
  and critical/high at the patch SLA; medium, low and none carry no
  patch SLA but are listed as OPEN_FINDING info lines, and any unpatched
  finding with no compensating controls recorded is REVIEW.
- `status`: one of open, unpatched, patched, closed or fixed. Anything
  else is STATUS_UNKNOWN REVIEW. A patched/closed/fixed status with no
  usable `patchedDate` is PATCHED_DATE_UNKNOWN REVIEW, an open status
  with a `patchedDate` is STATUS_DATE_MISMATCH REVIEW, and a
  `patchedDate` before the reported or known-exploited date is
  PATCHED_BEFORE_REPORTED REVIEW.

## assurance.json

```json
{
  "assurance": [
    {
      "system": "legacy-contact-centre",
      "lastVulnScan": "2026-12-10",
      "lastPentest": "2026-06-15",
      "detectionSource": "internal-monitoring"
    }
  ]
}
```

Defaults: scan at most 90 days old, pentest at most 365 days old. A
`detectionSource` naming an external party (external, regulator,
third-party, vendor, researcher) is flagged: the estate did not find it
itself, and a missing `detectionSource` is DETECTION_SOURCE_UNKNOWN
REVIEW. No assurance record at all is its own REVIEW finding. One record
per system: duplicates gate as REVIEW and every record is checked.

## decisions.json

```json
{
  "decisions": [
    {
      "system": "legacy-contact-centre",
      "decision": "notify-if-customer-data-taken",
      "signer": "ciso-office",
      "date": "2026-11-01",
      "rationale": "Rule signed before any incident."
    }
  ]
}
```

A system holding customer data with no decision record, or a record with
no decision, signer, date or rationale, is a REVIEW finding. A decision
date in the future or not a real calendar date is also REVIEW. The
point is that the notify-or-not call has a named owner before an
incident forces it.

## Secret-like values

If the input accidentally carries secret-like fields, legacygate counts
their presence and reports SECRET_IN_INPUT. Key matching splits
camelCase and separators and looks for password, passwd, secret, token,
credential(s), authorization, bearer, cookie, apiKey, accessKey,
privateKey, secretKey and similar, so `clientSecret`, `api_token`,
`accessToken`, `aws_secret_access_key` and `credentials` all count.
Values are never printed in any output format (text, JSON, SARIF,
summary, inventory, explain, validate); only the count is reported.
`explain` and `inventory` surface estate-wide input findings too, so a
clean system inside a messy estate does not read as CONTAINED there
while `scan` says REVIEW.

## Gate defaults (all configurable on the command line)

| Setting | Default | Flag |
|---|---|---|
| Known-exploited patch SLA | 14 days | `--kev-sla-days` |
| Other critical/high patch SLA | 30 days | `--patch-sla-days` |
| Vulnerability scan max age | 90 days | `--scan-max-age-days` |
| Penetration test max age | 365 days | `--pentest-max-age-days` |

## Command-line flags

Every command accepts `--help`/`-h` (prints help, exit 0, reads and
writes nothing). Flags are validated strictly: an unknown flag, a flag
the command does not accept, a missing flag value, a `--today` that is
not a real calendar date, a `--fail-on` outside exposed/review/never,
or an SLA flag that is not a non-negative integer is a clear error with
exit 2. Nothing falls back silently to a default, because a silent
fallback in a CI gate reads as a pass. `--flag=value` works as well as
`--flag value`.
