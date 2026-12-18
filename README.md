# raqib · رقيب

> **raqib** (رقيب, "watcher") — a watcher over your `.env` before deploy.
> Formerly `env-check-kit`; same API, new name. The old package name
> and `env-check-kit` CLI alias still work, but new installs should
> use `@6afe/raqib`.

Parse, validate and compare `.env` files — catch missing variables and
leaked-looking secrets **before** deploy. Zero dependencies, ESM,
Node ≥ 18, TypeScript types included, with a CLI for CI.

The classic deploy failure: `.env.example` gained `DATABASE_URL` last
week, production `.env` never did, and the app crashes at 3am.
`raqib` turns that into a failing CI step instead. It also
warns when a real-looking secret (an `sk-…` key, a `ghp_…` token, a
private key) is committed in `.env.example`, and can redact a file so
it is safe to paste into a bug report. Error messages and warnings
never echo full values.

## Install

```bash
npm install @6afe/raqib
# or use the CLI without installing:
npx @6afe/raqib check .env.example .env
```

## CLI

```bash
# Fail CI when .env drifts from .env.example (missing/empty vars,
# or suspicious secrets committed in the example):
npx @6afe/raqib check .env.example .env
npx @6afe/raqib check .env.example .env --strict   # extra vars also fail
npx @6afe/raqib check .env.example .env --json

# Validate parse errors + suspicious secrets, optionally against a schema:
npx @6afe/raqib validate .env --schema env.schema.json

# Scan a file for committed-looking secrets:
npx @6afe/raqib secrets .env.example

# Print a shareable, masked copy:
npx @6afe/raqib redact .env --keep NODE_ENV,PORT

# List parsed keys (values masked unless --show-values):
npx @6afe/raqib parse .env --json

# Diff two environments (staging vs production), values masked:
npx @6afe/raqib diff .env.staging .env.production

# Production-readiness guard (required keys, placeholders, weak
# secrets, localhost/http URLs, debug flags, NODE_ENV):
npx @6afe/raqib prod .env.production --require DATABASE_URL,API_KEY

# Infer a schema from the .env that already works:
npx @6afe/raqib schema .env > env.schema.json

# Check ${VAR} / $VAR references resolve (names only, no values printed):
npx @6afe/raqib expand .env            # add --with-env to resolve against process.env

# Make a .env.example from your .env (values blanked, comments kept):
npx @6afe/raqib example .env --keep NODE_ENV,PORT > .env.example

# Re-run the check every time either file changes:
npx @6afe/raqib watch .env.example .env
```

Exit codes: `0` ok, `1` problems found, `2` usage/IO error.
Use `-` as a file name to read from stdin.

A JSON schema for `validate`:

```json
{
  "PORT":     { "type": "port", "required": true },
  "DATABASE_URL": { "type": "url", "required": true },
  "NODE_ENV": { "enum": ["development", "test", "production"], "default": "development" },
  "DEBUG":    { "type": "boolean", "default": false }
}
```

## Library

```js
import {
  parseEnv,
  stringifyEnv,
  compareEnv,
  validateEnv,
  findSuspiciousSecrets,
  redactEnv,
} from "@6afe/raqib";

// Parse: quotes, escapes, export prefix, inline comments,
// multiline values, duplicate + error reporting with line numbers.
const { values, entries, comments, duplicates, errors } =
  parseEnv('export PORT=8080 # http\nNAME="my app"\n');

// Drift check between .env.example and .env:
const exampleText = "DATABASE_URL=\nAPI_KEY=your-key-here\n";
const actualText = "API_KEY=\n";
const drift = compareEnv(exampleText, actualText);
// { missing: ["DATABASE_URL"], extra: [], empty: ["API_KEY"], ok: false }

// Validate + coerce types, apply defaults:
const { valid, errors: problems, values: config } = validateEnv(values, {
  PORT: { type: "port", default: 3000 },
  DEBUG: { type: "boolean", default: false },
  APP_URL: { type: "url", required: true },
  NODE_ENV: { enum: ["development", "production"] },
});
// config.PORT is a number, config.DEBUG a boolean, config.APP_URL a URL.

// Catch secrets committed in example files (masked previews only):
const warnings = findSuspiciousSecrets(exampleText);
// [{ key: "API_KEY", line: 3, severity: "high",
//    reason: "looks like an OpenAI-style API key (sk-)",
//    preview: "sk-… (24 chars)" }]

// Safe-to-share copy:
console.log(redactEnv(actualText, { keep: ["NODE_ENV"] }));

// Serialize back, quoting only when needed:
stringifyEnv({ NAME: "my app", PORT: "8080" });
// 'NAME="my app"\nPORT=8080\n'
```

## API

| Function | Description |
| --- | --- |
| `parseEnv(text)` | Parse .env text → `{ values, entries, comments, duplicates, errors }` with line numbers |
| `stringifyEnv(values)` | Serialize object/Map/entries to .env text with proper quoting |
| `compareEnv(example, actual)` | Drift report: `{ missing, extra, empty, ok }` |
| `validateEnv(values, schema)` | Type coercion (`string`/`number`/`integer`/`boolean`/`url`/`email`/`port`/`json`/`list`), `required`, `pattern`, `enum`, `default`, `min`/`max`/`minLength`/`maxLength` |
| `findSuspiciousSecrets(text)` | Warnings for known token prefixes, private keys, JWTs, high-entropy values |
| `redactEnv(text, options?)` | Mask values for safe sharing; `keep` leaves named keys visible |
| `diffEnv(left, right, options?)` | Environment diff: `{ added, removed, changed, unchanged, summary }`, values masked unless `{ reveal: true }` |
| `checkProduction(values, options?)` | Deploy guard: required-in-prod keys, placeholders, weak/short secrets, localhost & plain-http URLs, debug flags, `NODE_ENV` — `{ ok, errors, warnings }` with codes |
| `mergeEnv(...sources)` | Layer `.env` sources (later wins) with override list and per-key provenance |
| `expandEnv(input, options?)` | Resolve `$VAR` / `${VAR}` / `${VAR:-default}` between values → `{ values, expanded, unresolved, cycles, ok }`; single-quoted values and `\$` stay literal; `env` / `preferEnv` options |
| `generateExample(text, options?)` | Build a `.env.example` from a `.env`: values blanked, comments/layout/`export` kept; `keep`, `placeholder` |
| `inferSchema(values)` | Guess a `validateEnv` schema (port/url/email/boolean/…) from an existing `.env`; secret keys get `minLength`, no values copied |

Notes:

- `parseEnv` never expands `${VAR}`; call `expandEnv` when you want it.
- Duplicate keys: last value wins, key reported in `duplicates`.
- Secret detection is heuristic: it catches common accidents, it is
  not a guarantee. Rotate any secret that was ever committed.
- Placeholders like `your-api-key-here`, `<token>` and `changeme`
  are not flagged.

## Demo

Open [`examples/demo.html`](examples/demo.html) via any static server
(e.g. `npx serve .`) to try drift checking, secret scanning and
redaction in the browser.

## Development

```bash
npm test   # node --test, no dependencies to install
```

## License

[MIT](LICENSE)

## What's new in 1.3.0

`expandEnv` (dotenv-style `${VAR}` / `${VAR:-default}` expansion with
unresolved/circular reporting), `generateExample` (.env → .env.example),
and CLI `expand`, `example`, `watch`.

## What's new in 1.2.0

**Rebrand: `env-check-kit` is now `@6afe/raqib`** (the old CLI name remains
as an alias). New: `diffEnv` (masked environment diffs),
`checkProduction` (required-in-prod + placeholder/weak-secret/
localhost/debug guard), `mergeEnv` (layered sources with
provenance), and `inferSchema`. CLI gains `diff`, `prod`, and
`schema` commands.
