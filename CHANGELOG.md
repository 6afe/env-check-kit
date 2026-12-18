# Changelog

## 1.3.0

- `expandEnv` — resolve `$VAR`, `${VAR}`, `${VAR:-default}` and
  `${VAR-default}` references between values (dotenv-expand style).
  Single-quoted values and `\$` stay literal; optional `env` /
  `preferEnv` options; undefined and circular references are reported
  by key name only, never by value.
- `generateExample` — build a `.env.example` from a real `.env`
  (values blanked, comments/blank lines/`export` kept, `keep` and
  `placeholder` options).
- CLI: `expand`, `example` and `watch` (re-runs `check` on every change
  to either file).
- `parseEnv` entries now include `endLine` (additive).
- Tests: CLI tests no longer fail on Windows paths with spaces
  (`fileURLToPath` instead of `URL.pathname`).

## 1.2.0

- **Rebrand: `env-check-kit` is now `@6afe/raqib`** (رقيب, "watcher"). Same
  API; the `env-check-kit` CLI name remains as an alias.
- `diffEnv` — added/removed/changed between two environments,
  values masked by default (`{ reveal: true }` to show).
- `checkProduction` — production guard: required-in-prod keys,
  placeholders, weak/short secrets, localhost and plain-http URLs,
  debug flags, `NODE_ENV`; coded errors/warnings, values never echoed.
- `mergeEnv` — layered sources (later wins) with provenance.
- `inferSchema` — guess a `validateEnv` schema from an existing .env.
- CLI: `diff`, `prod`, and `schema` commands.

## 1.1.0

- New schema types: `integer`, `json`, `list`; new rule constraints
  `min` / `max` / `minLength` / `maxLength`; `validateEnv` option
  `{ allowUnknown: false }` to reject undocumented variables.
- Fixed `__proto__` keys mutating the values object's prototype
  instead of becoming an own property.
- Global/sticky-flag `pattern` regexes no longer flip results
  between calls via `lastIndex`.
- Secret scan detects Anthropic (`sk-ant-`) and Hugging Face
  (`hf_`) tokens.

## 1.0.0

- Initial release.
- `parseEnv`: quotes with escapes, multiline values, `export` prefix,
  inline/standalone comments, duplicate and error reporting with line
  numbers.
- `stringifyEnv` with minimal quoting and round-trip safety.
- `compareEnv` drift detection between `.env.example` and `.env`.
- `validateEnv` schema validation with type coercion
  (string/number/boolean/url/email/port), `required`, `pattern`,
  `enum` and `default`.
- `findSuspiciousSecrets`: known token prefixes, private keys, JWTs,
  high-entropy values; masked previews only.
- `redactEnv` for safe-to-share masked copies.
- CLI: `check`, `validate`, `secrets`, `redact`, `parse` with
  meaningful exit codes and `--json` output.
