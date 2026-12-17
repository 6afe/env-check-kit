# Changelog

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
