# Examples (all synthetic)

Every name, count and date here is invented for demonstration. The
`hmrc-shape` case is shaped like a public incident pattern (a known flaw
reported months before exploitation, no scan or pentest dates, an unsigned
notify-or-not decision) but contains no real organisation data.

Run them with a fixed date so the output is stable:

```bash
node dist/cli.js scan examples/hmrc-shape --today 2026-12-19   # EXPOSED, exit 1
node dist/cli.js scan examples/clean --today 2026-12-19        # CONTAINED, exit 0
node dist/cli.js scan examples/mixed --today 2026-12-19        # REVIEW, exit 2
node dist/cli.js inventory examples/mixed --today 2026-12-19
node dist/cli.js explain legacy-contact-centre examples/hmrc-shape --today 2026-12-19
```
