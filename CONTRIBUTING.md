# Contributing

Thanks for helping improve env-check-kit.

## Development

```bash
npm test   # node --test; there are no dependencies to install
```

Node ≥ 18 is required. The package is ESM-only and dependency-free —
please keep it that way.

## Guidelines

- Add a test for every behavior change (`test/index.test.js`).
- Never use real secrets in tests or examples; use obviously fake
  strings such as `sk-fakefakefakefakefake1234`.
- Error messages and warnings must never echo full env values.
- Keep the public API backward compatible within a major version;
  note user-facing changes in `CHANGELOG.md`.

## Reporting issues

Open an issue with a minimal `.env` snippet. Run it through
`npx env-check-kit redact .env` first so no real values are shared.
