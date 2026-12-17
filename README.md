# env-check-kit

Parse, validate and compare `.env` files — catch missing variables and
leaked-looking secrets **before** deploy. Zero dependencies, ESM,
Node ≥ 18, TypeScript types included, with a CLI for CI.

The classic deploy failure: `.env.example` gained `DATABASE_URL` last
week, production `.env` never did, and the app crashes at 3am.
`env-check-kit` turns that into a failing CI step instead. It also
warns when a real-looking secret (an `sk-…` key, a `ghp_…` token, a
private key) is committed in `.env.example`, and can redact a file so
it is safe to paste into a bug report. Error messages and warnings
never echo full values.

## Install

```bash
npm install env-check-kit
# or use the CLI without installing:
npx env-check-kit check .env.example .env
```

## CLI

```bash
# Fail CI when .env drifts from .env.example (missing/empty vars,
# or suspicious secrets committed in the example):
npx env-check-kit check .env.example .env
npx env-check-kit check .env.example .env --strict   # extra vars also fail
npx env-check-kit check .env.example .env --json

# Validate parse errors + suspicious secrets, optionally against a schema:
npx env-check-kit validate .env --schema env.schema.json

# Scan a file for committed-looking secrets:
npx env-check-kit secrets .env.example

# Print a shareable, masked copy:
npx env-check-kit redact .env --keep NODE_ENV,PORT

# List parsed keys (values masked unless --show-values):
npx env-check-kit parse .env --json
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
} from "env-check-kit";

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

Notes:

- Variable expansion (`${VAR}`) is intentionally **not** performed.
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

## What's new in 1.1.0

Schema types `integer`, `json` and `list` (comma-separated), rule
constraints `min`/`max`/`minLength`/`maxLength`, and
`validateEnv(values, schema, { allowUnknown: false })` to fail on
undocumented variables.
