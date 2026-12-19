# Contributing

Issues and pull requests are welcome. Keep the core properties intact:
zero runtime dependencies, fully offline, secret values are counted and
never printed, and unknown states report REVIEW instead of guessing safe.

```bash
npm ci
npm test
npm run lint
node scripts/preflight.js
```

New verdict rules need a unit test for the positive case and one for the
negative case. Example data must stay synthetic.
