# Input format

legacygate reads JSON you supply. Nothing is fetched, no credentials are
used, and the tool never connects to the systems it describes. Put four
files in one directory (or pass files explicitly, or one combined
`legacygate.json` with the same top-level keys). `legacygate init` writes
a starter set; `legacygate validate <dir>` checks the shape.

Dates are `YYYY-MM-DD`. Missing fields are reported as UNKNOWN and push
the verdict to REVIEW. They are never guessed safe.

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
itself. No assurance record at all is its own REVIEW finding.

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
no signer, date or rationale, is a REVIEW finding. The point is that the
notify-or-not call has a named owner before an incident forces it.

## Secret-like values

If the input accidentally carries fields named password, secret, token,
apiKey and similar, legacygate counts their presence and reports
SECRET_IN_INPUT. Values are never printed in any output format.

## Gate defaults (all configurable on the command line)

| Setting | Default | Flag |
|---|---|---|
| Known-exploited patch SLA | 14 days | `--kev-sla-days` |
| Other critical/high patch SLA | 30 days | `--patch-sla-days` |
| Vulnerability scan max age | 90 days | `--scan-max-age-days` |
| Penetration test max age | 365 days | `--pentest-max-age-days` |
