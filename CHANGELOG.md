# Changelog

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
