/**
 * raqib · رقيب (formerly env-check-kit)
 * Parse, validate and compare .env files, and catch missing variables
 * and leaked-looking secrets before deploy. Zero dependencies.
 *
 * Security note: error messages and secret warnings never echo full
 * values, so output is safe to paste into CI logs and bug reports.
 */

const KEY_PATTERN = /^[A-Za-z_][A-Za-z0-9_.-]*$/;
const ASSIGNMENT_PATTERN =
  /^(export[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*=[ \t]*(.*)$/;
const BARE_KEY_PATTERN = /^(export[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]*)$/;

function assertString(value, name = "text") {
  if (typeof value !== "string") {
    throw new TypeError(`${name} must be a string`);
  }
  return value;
}

function unescapeDoubleQuoted(value) {
  return value.replace(/\\(u[0-9a-fA-F]{4}|.)/g, (match, esc) => {
    switch (esc) {
      case "n": return "\n";
      case "r": return "\r";
      case "t": return "\t";
      case "\\": return "\\";
      case '"': return '"';
      case "'": return "'";
      case "`": return "`";
      case "$": return "$";
      default:
        if (esc.startsWith("u")) {
          return String.fromCharCode(Number.parseInt(esc.slice(1), 16));
        }
        return match;
    }
  });
}

/**
 * Parse the value part of an assignment that may span multiple physical
 * lines (quoted values). `lines` is the remaining physical lines starting
 * at the assignment; returns how many extra lines were consumed.
 */
function parseValue(firstChunk, lines, startIndex) {
  const chunk = firstChunk;
  const quote = chunk[0];

  if (quote === '"' || quote === "'" || quote === "`") {
    let body = chunk.slice(1);
    let consumed = 0;
    for (;;) {
      // Find the closing quote. In double quotes, \" is escaped.
      let closeAt = -1;
      for (let i = 0; i < body.length; i++) {
        if (quote === '"' && body[i] === "\\") { i++; continue; }
        if (body[i] === quote) { closeAt = i; break; }
      }
      if (closeAt !== -1) {
        const rawValue = body.slice(0, closeAt);
        const rest = body.slice(closeAt + 1).trim();
        const comment = rest.startsWith("#") ? rest.slice(1).trim() : null;
        return {
          value: quote === '"' ? unescapeDoubleQuoted(rawValue) : rawValue,
          quote: quote === '"' ? "double" : quote === "'" ? "single" : "backtick",
          comment,
          consumed,
          unterminated: false,
        };
      }
      if (startIndex + consumed + 1 >= lines.length) {
        return {
          value: quote === '"' ? unescapeDoubleQuoted(body) : body,
          quote: quote === '"' ? "double" : quote === "'" ? "single" : "backtick",
          comment: null,
          consumed,
          unterminated: true,
        };
      }
      consumed++;
      body += "\n" + lines[startIndex + consumed];
    }
  }

  // Unquoted: an inline comment starts at whitespace followed by #.
  let comment = null;
  let value = chunk;
  const commentMatch = value.match(/[ \t]+#(.*)$/);
  if (commentMatch) {
    comment = commentMatch[1].trim();
    value = value.slice(0, commentMatch.index);
  } else if (value.startsWith("#")) {
    comment = value.slice(1).trim();
    value = "";
  }
  return { value: value.trim(), quote: null, comment, consumed: 0, unterminated: false };
}

/**
 * Parse .env text.
 *
 * Handles single/double/backtick quotes (with escapes in double quotes),
 * multiline quoted values, the `export ` prefix, inline and standalone
 * comments, empty values and CRLF line endings. Variable expansion
 * (${VAR}) is intentionally NOT performed.
 *
 * @returns {{
 *   values: Record<string, string>,
 *   entries: Array<{key: string, value: string, line: number, endLine: number,
 *     exported: boolean, quote: string|null, comment: string|null}>,
 *   comments: Array<{line: number, text: string}>,
 *   duplicates: string[],
 *   errors: Array<{line: number, message: string}>,
 * }}
 * `values` preserves first-seen key order; for duplicate keys the last
 * value wins and the key is listed in `duplicates`.
 */
function setValue(values, key, value) {
  // "__proto__" must become an own property, not mutate the prototype.
  if (key === "__proto__") {
    Object.defineProperty(values, key, {
      value, enumerable: true, writable: true, configurable: true,
    });
  } else {
    values[key] = value;
  }
}

export function parseEnv(text) {
  const source = assertString(text).replace(/^\uFEFF/, "");
  const lines = source.split(/\r\n|\r|\n/);
  const values = {};
  const entries = [];
  const comments = [];
  const duplicates = [];
  const errors = [];

  for (let i = 0; i < lines.length; i++) {
    const lineNumber = i + 1;
    const trimmed = lines[i].trim();
    if (trimmed === "") continue;
    if (trimmed.startsWith("#")) {
      comments.push({ line: lineNumber, text: trimmed.slice(1).trim() });
      continue;
    }

    const assignment = trimmed.match(ASSIGNMENT_PATTERN);
    if (!assignment) {
      const bare = trimmed.match(BARE_KEY_PATTERN);
      if (bare) {
        const key = bare[2];
        entries.push({
          key, value: "", line: lineNumber,
          exported: Boolean(bare[1]), quote: null, comment: null, endLine: lineNumber,
        });
        if (Object.hasOwn(values, key) && !duplicates.includes(key)) duplicates.push(key);
        setValue(values, key, "");
        continue;
      }
      errors.push({ line: lineNumber, message: "not a KEY=value assignment" });
      continue;
    }

    const [, exportPrefix, key, rawValue] = assignment;
    const parsed = parseValue(rawValue, lines, i);
    if (parsed.unterminated) {
      errors.push({ line: lineNumber, message: `unterminated quoted value for ${key}` });
    }
    entries.push({
      key,
      value: parsed.value,
      line: lineNumber,
      exported: Boolean(exportPrefix),
      quote: parsed.quote,
      comment: parsed.comment,
      endLine: lineNumber + parsed.consumed,
    });
    if (Object.hasOwn(values, key) && !duplicates.includes(key)) duplicates.push(key);
    setValue(values, key, parsed.value);
    i += parsed.consumed;
  }

  return { values, entries, comments, duplicates, errors };
}

function toValues(input, name = "values") {
  if (typeof input === "string") return parseEnv(input).values;
  if (input instanceof Map) return Object.fromEntries(input);
  if (input && typeof input === "object") {
    if (input.values && typeof input.values === "object" && Array.isArray(input.entries)) {
      return input.values;
    }
    return input;
  }
  throw new TypeError(`${name} must be .env text, a parse result, a Map, or an object`);
}

const SAFE_UNQUOTED = /^[A-Za-z0-9_./:@%+=,-]+$/;

function quoteValue(value) {
  if (value === "") return "";
  if (SAFE_UNQUOTED.test(value)) return value;
  const escaped = value
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\n/g, "\\n")
    .replace(/\r/g, "\\r")
    .replace(/\t/g, "\\t");
  return `"${escaped}"`;
}

/**
 * Serialize values (object, Map, or entries array) back to .env text,
 * quoting values that contain spaces, #, quotes or newlines.
 */
export function stringifyEnv(values) {
  let pairs;
  if (Array.isArray(values)) {
    pairs = values.map((entry) => [entry.key, entry.value]);
  } else {
    pairs = Object.entries(toValues(values));
  }
  const lines = pairs.map(([key, value]) => {
    if (!KEY_PATTERN.test(key)) {
      throw new TypeError(`invalid env key: ${key}`);
    }
    return `${key}=${quoteValue(value == null ? "" : String(value))}`;
  });
  return lines.length ? lines.join("\n") + "\n" : "";
}

/**
 * Compare an example file (.env.example) against the actual .env to
 * catch configuration drift before deploy.
 *
 * @returns {{missing: string[], extra: string[], empty: string[], ok: boolean}}
 * missing: in example, absent from actual.
 * extra:   in actual, not documented in example.
 * empty:   present in both, but empty in actual.
 */
export function compareEnv(exampleText, actualText) {
  const example = toValues(exampleText, "exampleText");
  const actual = toValues(actualText, "actualText");
  const missing = [];
  const empty = [];
  for (const key of Object.keys(example)) {
    if (!Object.hasOwn(actual, key)) missing.push(key);
    else if (actual[key] === "") empty.push(key);
  }
  const extra = Object.keys(actual).filter((key) => !Object.hasOwn(example, key));
  return { missing, extra, empty, ok: missing.length === 0 && empty.length === 0 };
}

const BOOLEAN_VALUES = new Map([
  ["true", true], ["1", true], ["yes", true], ["on", true],
  ["false", false], ["0", false], ["no", false], ["off", false],
]);
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function coerceValue(name, raw, rule, errors) {
  const type = rule.type ?? "string";
  switch (type) {
    case "string":
      return raw;
    case "number": {
      const num = Number(raw);
      if (raw.trim() === "" || !Number.isFinite(num)) {
        errors.push({ name, message: "must be a number" });
        return raw;
      }
      return num;
    }
    case "boolean": {
      const bool = BOOLEAN_VALUES.get(raw.trim().toLowerCase());
      if (bool === undefined) {
        errors.push({ name, message: "must be a boolean (true/false/1/0/yes/no/on/off)" });
        return raw;
      }
      return bool;
    }
    case "port": {
      const port = Number(raw);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        errors.push({ name, message: "must be a port number between 1 and 65535" });
        return raw;
      }
      return port;
    }
    case "url": {
      try {
        return new URL(raw);
      } catch {
        errors.push({ name, message: "must be a valid URL" });
        return raw;
      }
    }
    case "integer": {
      const num = Number(raw);
      if (raw.trim() === "" || !Number.isInteger(num)) {
        errors.push({ name, message: "must be an integer" });
        return raw;
      }
      return num;
    }
    case "json": {
      try {
        return JSON.parse(raw);
      } catch {
        errors.push({ name, message: "must be valid JSON" });
        return raw;
      }
    }
    case "list": {
      // Comma-separated; items trimmed, empties dropped.
      return raw.split(",").map((item) => item.trim()).filter((item) => item !== "");
    }
    case "email": {
      if (!EMAIL_PATTERN.test(raw.trim())) {
        errors.push({ name, message: "must be a valid email address" });
      }
      return raw;
    }
    default:
      errors.push({ name, message: `unknown schema type: ${type}` });
      return raw;
  }
}

/**
 * Validate env values against a schema and coerce types.
 *
 * schema maps name -> { required, type, pattern, enum, default } where
 * type is 'string' | 'number' | 'boolean' | 'url' | 'email' | 'port'.
 * Defaults apply when a variable is missing or empty. Keys not in the
 * schema pass through unchanged. Error messages never echo values.
 *
 * @returns {{valid: boolean, errors: Array<{name, message}>, values: object}}
 */
export function validateEnv(values, schema, options = {}) {
  const input = toValues(values);
  if (!schema || typeof schema !== "object") {
    throw new TypeError("schema must be an object");
  }
  const errors = [];
  const result = { ...input };
  if (options.allowUnknown === false) {
    for (const key of Object.keys(input)) {
      if (!Object.hasOwn(schema, key)) {
        errors.push({ name: key, message: "is not in the schema (unknown variable)" });
      }
    }
  }

  for (const [name, rule] of Object.entries(schema)) {
    if (!rule || typeof rule !== "object") {
      throw new TypeError(`schema rule for ${name} must be an object`);
    }
    let raw = input[name];
    const isMissing = raw === undefined || raw === "";
    if (isMissing && rule.default !== undefined) {
      raw = String(rule.default);
      result[name] = raw;
    } else if (isMissing) {
      if (rule.required) {
        errors.push({
          name,
          message: raw === undefined ? "is required but missing" : "is required but empty",
        });
      }
      continue;
    }

    const before = errors.length;
    const coerced = coerceValue(name, String(raw), rule, errors);
    result[name] = coerced;
    if (errors.length > before) continue;

    if (rule.min !== undefined && typeof coerced === "number" && coerced < rule.min) {
      errors.push({ name, message: `must be >= ${rule.min}` });
      continue;
    }
    if (rule.max !== undefined && typeof coerced === "number" && coerced > rule.max) {
      errors.push({ name, message: `must be <= ${rule.max}` });
      continue;
    }
    if (rule.minLength !== undefined && String(raw).length < rule.minLength) {
      errors.push({ name, message: `must be at least ${rule.minLength} characters` });
      continue;
    }
    if (rule.maxLength !== undefined && String(raw).length > rule.maxLength) {
      errors.push({ name, message: `must be at most ${rule.maxLength} characters` });
      continue;
    }
    if (rule.pattern !== undefined) {
      // Rebuild without g/y so a stateful regex can't flip results
      // between calls via lastIndex.
      const pattern = rule.pattern instanceof RegExp
        ? new RegExp(rule.pattern.source, rule.pattern.flags.replace(/[gy]/g, ""))
        : new RegExp(rule.pattern);
      if (!pattern.test(String(raw))) {
        errors.push({ name, message: `must match pattern ${pattern}` });
        continue;
      }
    }
    if (rule.enum !== undefined) {
      const allowed = rule.enum.map(String);
      if (!allowed.includes(String(raw)) && !rule.enum.includes(coerced)) {
        errors.push({ name, message: `must be one of: ${allowed.join(", ")}` });
      }
    }
  }

  return { valid: errors.length === 0, errors, values: result };
}

const KNOWN_SECRET_PATTERNS = [
  { reason: "looks like a private key", pattern: /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----/ },
  { reason: "looks like an Anthropic API key (sk-ant-)", pattern: /\bsk-ant-[A-Za-z0-9_-]{16,}/ },
  { reason: "looks like an OpenAI-style API key (sk-)", pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}/ },
  { reason: "looks like a Hugging Face token (hf_)", pattern: /\bhf_[A-Za-z0-9]{20,}/ },
  { reason: "looks like a GitHub token (ghp_/gho_/github_pat_)", pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}/ },
  { reason: "looks like an AWS access key id (AKIA)", pattern: /\bAKIA[0-9A-Z]{16}\b/ },
  { reason: "looks like a Slack token (xox)", pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}/ },
  { reason: "looks like a Google API key (AIza)", pattern: /\bAIza[0-9A-Za-z_-]{20,}/ },
  { reason: "looks like a GitLab token (glpat-)", pattern: /\bglpat-[A-Za-z0-9_-]{16,}/ },
  { reason: "looks like an npm token (npm_)", pattern: /\bnpm_[A-Za-z0-9]{20,}/ },
  { reason: "looks like a SendGrid API key (SG.)", pattern: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/ },
  { reason: "looks like a JWT", pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}/ },
  { reason: "looks like a Stripe secret key", pattern: /\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}/ },
];

// Only whole-value placeholders are ignored. Words like "test" or "fake"
// must NOT exempt a value: real keys contain them too (e.g. Stripe
// rk_test_… keys), and a committed test key is still a leaked key.
const PLACEHOLDER_PATTERN =
  /^(?:<.*>|\$\{.*\}|your[-_ ].*|.*(?:example|placeholder|changeme|change-me|replace[-_ ]?me|xxx+|todo|redacted).*|none|null|undefined|\*\*\*)$/i;
const SECRET_KEY_PATTERN = /(SECRET|TOKEN|PASSWORD|PASSWD|API[_-]?KEY|PRIVATE|CREDENTIAL|AUTH)/i;

function maskPreview(value) {
  const compact = value.replace(/\s+/g, " ");
  return `${compact.slice(0, 3)}… (${value.length} chars)`;
}

function shannonEntropy(value) {
  const counts = new Map();
  for (const char of value) counts.set(char, (counts.get(char) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function looksHighEntropy(value) {
  if (value.length < 32) return false;
  if (/\s/.test(value)) return false;
  if (/^https?:\/\//i.test(value)) return false;
  const classes =
    Number(/[a-z]/.test(value)) + Number(/[A-Z]/.test(value)) +
    Number(/[0-9]/.test(value)) + Number(/[^A-Za-z0-9]/.test(value));
  if (classes < 3) return false;
  return shannonEntropy(value) >= 4.2;
}

/**
 * Scan .env text for values that look like real secrets — the kind that
 * must never be committed in .env.example. Detects known token prefixes
 * (sk-, ghp_, AKIA, private keys, JWTs, …), high-entropy strings, and
 * long values under secret-sounding key names. Placeholders such as
 * "your-api-key-here" or "<token>" are ignored.
 *
 * Warnings contain a masked preview only, never the full value.
 *
 * @returns {Array<{key: string|null, line: number, reason: string,
 *   severity: "high"|"medium", preview: string}>}
 */
export function findSuspiciousSecrets(text) {
  const parsed = typeof text === "string" ? parseEnv(text) : text;
  if (!parsed || !Array.isArray(parsed.entries)) {
    throw new TypeError("text must be .env text or a parse result");
  }
  const warnings = [];

  for (const entry of parsed.entries) {
    const value = entry.value.trim();
    if (value === "" || PLACEHOLDER_PATTERN.test(value)) continue;

    let matched = false;
    for (const { reason, pattern } of KNOWN_SECRET_PATTERNS) {
      if (pattern.test(value)) {
        warnings.push({
          key: entry.key, line: entry.line, reason,
          severity: "high", preview: maskPreview(value),
        });
        matched = true;
        break;
      }
    }
    if (matched) continue;

    if (looksHighEntropy(value)) {
      warnings.push({
        key: entry.key, line: entry.line,
        reason: "long high-entropy value that looks like a real secret",
        severity: "medium", preview: maskPreview(value),
      });
    } else if (SECRET_KEY_PATTERN.test(entry.key) && value.length >= 16) {
      warnings.push({
        key: entry.key, line: entry.line,
        reason: "long value under a secret-sounding key name",
        severity: "medium", preview: maskPreview(value),
      });
    }
  }

  for (const comment of parsed.comments ?? []) {
    for (const { reason, pattern } of KNOWN_SECRET_PATTERNS) {
      if (pattern.test(comment.text)) {
        warnings.push({
          key: null, line: comment.line,
          reason: `${reason} (in a comment)`,
          severity: "high", preview: maskPreview(comment.text),
        });
        break;
      }
    }
  }

  return warnings.sort((a, b) => a.line - b.line);
}

/**
 * Mask every non-empty value so the file is safe to share in bug
 * reports. Comments, blank lines, key order and `export ` prefixes are
 * preserved; unparseable lines are replaced with a placeholder comment
 * because they might contain secrets.
 *
 * options: { mask = "***", keep = [] } — keys in `keep` stay visible.
 */
export function redactEnv(text, options = {}) {
  const { mask = "***", keep = [] } = options;
  const source = assertString(text).replace(/^\uFEFF/, "");
  const parsed = parseEnv(source);
  const totalLines = source.split(/\r\n|\r|\n/).length;
  const entryByLine = new Map(parsed.entries.map((e) => [e.line, e]));
  const commentByLine = new Map((parsed.comments ?? []).map((c) => [c.line, c]));
  const errorLines = new Set(parsed.errors.map((e) => e.line));
  const keepSet = new Set(keep);

  // Lines consumed by multiline values must not leak: mark every line
  // between an entry's start and the next entry/comment/error line.
  const occupied = new Set([
    ...entryByLine.keys(), ...commentByLine.keys(), ...errorLines,
  ]);
  const output = [];
  for (let line = 1; line <= totalLines; line++) {
    if (entryByLine.has(line)) {
      const entry = entryByLine.get(line);
      const prefix = entry.exported ? "export " : "";
      const shown = entry.value === ""
        ? ""
        : keepSet.has(entry.key) ? quoteValue(entry.value) : mask;
      output.push(`${prefix}${entry.key}=${shown}`);
    } else if (commentByLine.has(line)) {
      output.push(`# ${commentByLine.get(line).text}`.trimEnd());
    } else if (errorLines.has(line)) {
      output.push("# [redacted unparseable line]");
    } else if (!occupied.has(line)) {
      // Blank line, or a continuation line of a multiline value.
      // Continuation lines are dropped; blanks are kept. A line is a
      // continuation when the previous entry's value contains a newline
      // spanning it — approximated by checking raw content emptiness.
      const raw = source.split(/\r\n|\r|\n/)[line - 1] ?? "";
      if (raw.trim() === "") output.push("");
    }
  }
  return output.join("\n").replace(/\n+$/, "") + "\n";
}

/* ------------------------------------------------------------------ */
/* Diff, production guard, merge, schema inference (v1.2.0)           */
/* ------------------------------------------------------------------ */

function previewValue(value) {
  if (value === "") return "(empty)";
  return maskPreview(value);
}

/**
 * Diff two environments (e.g. staging vs production, or yesterday's
 * .env vs today's). Values are masked by default so the diff is safe
 * to paste into a PR or chat; pass `{ reveal: true }` to include the
 * raw values. Key order follows first appearance (left, then right).
 *
 * @returns {{added: Array, removed: Array, changed: Array,
 *   unchanged: string[], ok: boolean,
 *   summary: {added: number, removed: number, changed: number, unchanged: number}}}
 * `ok` is true when the two environments are identical.
 */
export function diffEnv(leftText, rightText, options = {}) {
  const left = toValues(leftText, "leftText");
  const right = toValues(rightText, "rightText");
  const reveal = options.reveal === true;
  const added = [];
  const removed = [];
  const changed = [];
  const unchanged = [];

  for (const key of Object.keys(left)) {
    if (!Object.hasOwn(right, key)) {
      removed.push(reveal ? { key, value: left[key] } : { key, preview: previewValue(left[key]) });
    } else if (left[key] !== right[key]) {
      changed.push(reveal
        ? { key, from: left[key], to: right[key] }
        : { key, fromPreview: previewValue(left[key]), toPreview: previewValue(right[key]) });
    } else {
      unchanged.push(key);
    }
  }
  for (const key of Object.keys(right)) {
    if (!Object.hasOwn(left, key)) {
      added.push(reveal ? { key, value: right[key] } : { key, preview: previewValue(right[key]) });
    }
  }
  return {
    added, removed, changed, unchanged,
    ok: added.length === 0 && removed.length === 0 && changed.length === 0,
    summary: {
      added: added.length, removed: removed.length,
      changed: changed.length, unchanged: unchanged.length,
    },
  };
}

const LOCAL_HOST_PATTERN = /^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\])(?::\d+)?(?:[/?#]|$)/i;
const WEAK_SECRET_VALUES = new Set([
  "secret", "password", "changeme", "change-me", "admin", "letmein",
  "123456", "12345678", "default", "test", "dev", "development",
]);

/**
 * Production-readiness guard: the checks you want to fail a deploy.
 *
 * options: {
 *   required: string[]        — keys that must exist and be non-empty
 *   requiredInProd: string[]  — alias of `required`
 *   minSecretLength: number   — default 16, for secret-sounding keys
 *   allowHttp: boolean        — default false; plain http:// URLs warn
 *   expectNodeEnv: string|false — default "production"; false skips
 * }
 *
 * Catches missing/empty required keys, placeholder values, weak or
 * short secrets, debug flags left on, localhost / plain-http URLs,
 * and a NODE_ENV that is not production. Messages never echo values.
 *
 * @returns {{ok: boolean,
 *   errors: Array<{name: string, code: string, message: string}>,
 *   warnings: Array<{name: string, code: string, message: string}>}}
 */
export function checkProduction(values, options = {}) {
  const input = toValues(values);
  const required = [...(options.required ?? []), ...(options.requiredInProd ?? [])];
  const minSecretLength = options.minSecretLength ?? 16;
  const expectNodeEnv = options.expectNodeEnv === undefined ? "production" : options.expectNodeEnv;
  const errors = [];
  const warnings = [];
  const error = (name, code, message) => errors.push({ name, code, message });
  const warn = (name, code, message) => warnings.push({ name, code, message });

  for (const name of required) {
    if (!Object.hasOwn(input, name)) {
      error(name, "required-missing", "is required in production but missing");
    } else if (String(input[name]).trim() === "") {
      error(name, "required-empty", "is required in production but empty");
    }
  }

  if (expectNodeEnv !== false && Object.hasOwn(input, "NODE_ENV") &&
      String(input.NODE_ENV).trim().toLowerCase() !== String(expectNodeEnv).toLowerCase()) {
    warn("NODE_ENV", "node-env", `is not "${expectNodeEnv}" — production-only optimizations and guards may be off`);
  }

  for (const [name, rawValue] of Object.entries(input)) {
    const value = String(rawValue);
    const trimmed = value.trim();
    if (trimmed === "") continue;

    if (PLACEHOLDER_PATTERN.test(trimmed) ||
        (SECRET_KEY_PATTERN.test(name) && WEAK_SECRET_VALUES.has(trimmed.toLowerCase()))) {
      error(name, "placeholder", "still holds a placeholder/example value");
      continue;
    }
    if (/^(DEBUG|VERBOSE|TRACE)$/i.test(name) || /_DEBUG$/i.test(name)) {
      if (["true", "1", "yes", "on"].includes(trimmed.toLowerCase())) {
        warn(name, "debug-on", "debug flag is enabled in production");
      }
    }
    if (SECRET_KEY_PATTERN.test(name)) {
      if (trimmed.length < minSecretLength) {
        error(name, "weak-secret", `secret is shorter than ${minSecretLength} characters`);
      } else if (new Set(trimmed).size <= 4) {
        warn(name, "low-entropy-secret", "secret uses very few distinct characters");
      }
    }
    const urlMatch = trimmed.match(/^(https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/([^/?#\s]+)/i);
    if (urlMatch) {
      const [, scheme, authority] = urlMatch;
      const host = authority.includes("@") ? authority.slice(authority.lastIndexOf("@") + 1) : authority;
      if (LOCAL_HOST_PATTERN.test(host)) {
        error(name, "localhost-url", "points at localhost — production will not reach it");
      } else if (scheme.toLowerCase() === "http" && options.allowHttp !== true) {
        warn(name, "http-url", "uses plain http:// instead of https://");
      }
      if (authority.includes("@")) {
        const password = authority.slice(0, authority.lastIndexOf("@")).split(":").slice(1).join(":");
        if (password && WEAK_SECRET_VALUES.has(password.toLowerCase())) {
          error(name, "weak-url-password", "URL embeds a weak/default password");
        }
      }
    } else if (LOCAL_HOST_PATTERN.test(trimmed.replace(/^https?:\/\//i, "")) &&
               /^(?:https?:\/\/)?(?:localhost|127\.)/i.test(trimmed)) {
      error(name, "localhost-url", "points at localhost — production will not reach it");
    }
  }

  return { ok: errors.length === 0, errors, warnings };
}

/**
 * Merge several .env sources left-to-right; later sources win, like
 * layered `.env` + `.env.production` + platform overrides. Accepts
 * text, parse results, Maps, or plain objects.
 *
 * @returns {{values: Record<string,string>, overridden: string[],
 *   sources: Record<string, number>}}
 * `sources[key]` is the index of the source that supplied the value;
 * `overridden` lists keys an earlier source set that a later one replaced.
 */
export function mergeEnv(...sources) {
  if (sources.length === 0) throw new TypeError("mergeEnv needs at least one source");
  const values = {};
  const sourceOf = {};
  const overridden = [];
  sources.forEach((source, index) => {
    const parsed = toValues(source, `sources[${index}]`);
    for (const [key, value] of Object.entries(parsed)) {
      if (Object.hasOwn(values, key) && !overridden.includes(key)) overridden.push(key);
      setValue(values, key, String(value));
      sourceOf[key] = index;
    }
  });
  return { values, overridden, sources: sourceOf };
}

function inferType(name, value) {
  const trimmed = value.trim();
  if (trimmed === "") return "string";
  if (/^(true|false|yes|no|on|off)$/i.test(trimmed)) return "boolean";
  if (/(^|_)PORT$/i.test(name) && /^\d+$/.test(trimmed)) {
    const port = Number(trimmed);
    if (port >= 1 && port <= 65535) return "port";
  }
  if (/^[a-z][a-z0-9+.-]*:\/\/\S+$/i.test(trimmed)) {
    try { new URL(trimmed); return "url"; } catch { /* fall through */ }
  }
  if (/^[^\s@:/]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) return "email";
  if (/^-?\d+$/.test(trimmed)) return "integer";
  if (/^-?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(trimmed)) return "number";
  if ((trimmed.startsWith("{") && trimmed.endsWith("}")) ||
      (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
    try { JSON.parse(trimmed); return "json"; } catch { /* fall through */ }
  }
  if (trimmed.includes(",") && trimmed.split(",").every((item) => item.trim() !== "")) {
    return "list";
  }
  return "string";
}

/**
 * Infer a `validateEnv` schema from an existing .env (e.g. generate
 * `env.schema.json` from the file that already works, then tighten
 * it by hand). Types are guessed from values — port, url, email,
 * boolean, integer, number, json, list, string. Secret-sounding
 * keys get a `minLength` and are marked required; empty values are
 * left optional. No values are copied into the schema.
 */
export function inferSchema(values, options = {}) {
  const input = toValues(values);
  const schema = {};
  for (const [name, rawValue] of Object.entries(input)) {
    const value = String(rawValue);
    const rule = { type: inferType(name, value) };
    if (value.trim() !== "") rule.required = true;
    if (SECRET_KEY_PATTERN.test(name) && value.trim() !== "") {
      rule.minLength = options.minSecretLength ?? 16;
    }
    schema[name] = rule;
  }
  return schema;
}

const REFERENCE_PATTERN =
  /\\\$|\$\{([A-Za-z_][A-Za-z0-9_.]*)(?:(:?-)([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)/g;

/**
 * Expand variable references (`$VAR`, `${VAR}`, `${VAR:-default}`,
 * `${VAR-default}`) between values, like dotenv-expand. `\$` is a literal
 * dollar sign, and single-quoted values are never expanded (when the
 * input is text or a parse result, which know the quote style).
 * Reference names are shell-style (letters, digits, `_`, `.`); keys with
 * `-` can be defined but not referenced.
 *
 * References resolve against the file first, then `options.env` (e.g.
 * `process.env`); set `preferEnv: true` to flip that. Undefined
 * references become "" and are reported in `unresolved`; circular
 * references are reported in `cycles`. The report names keys only and
 * never echoes values.
 *
 * @returns {{values: Record<string,string>, expanded: string[],
 *   unresolved: Array<{key: string, ref: string}>, cycles: string[][],
 *   ok: boolean}}
 */
export function expandEnv(input, options = {}) {
  const external = options.env ?? {};
  const preferEnv = Boolean(options.preferEnv);
  const quotes = new Map();
  if (typeof input === "string") input = parseEnv(input);
  if (input && !(input instanceof Map) && Array.isArray(input.entries) && input.values) {
    for (const entry of input.entries) quotes.set(entry.key, entry.quote);
  }
  const source = toValues(input);

  const done = new Map();
  const stack = [];
  const unresolved = [];
  const cycles = [];
  const expanded = [];

  const lookup = (key, name, optional) => {
    if (preferEnv && Object.hasOwn(external, name)) return String(external[name]);
    if (Object.hasOwn(source, name)) return resolve(name);
    if (Object.hasOwn(external, name)) return String(external[name]);
    if (!optional && !unresolved.some((u) => u.key === key && u.ref === name)) {
      unresolved.push({ key, ref: name });
    }
    return undefined;
  };

  const expandText = (key, text) =>
    text.replace(REFERENCE_PATTERN, (match, braced, op, fallback, bare) => {
      if (match === "\\$") return "$";
      const name = braced ?? bare;
      const found = lookup(key, name, op !== undefined);
      if (op === undefined) return found ?? "";
      const missing = found === undefined || (op === ":-" && found === "");
      return missing ? expandText(key, fallback) : found;
    });

  function resolve(key) {
    if (done.has(key)) return done.get(key);
    if (stack.includes(key)) {
      cycles.push([...stack.slice(stack.indexOf(key)), key]);
      return "";
    }
    const raw = source[key] == null ? "" : String(source[key]);
    if (quotes.get(key) === "single") {
      done.set(key, raw);
      return raw;
    }
    stack.push(key);
    const value = expandText(key, raw);
    stack.pop();
    done.set(key, value);
    if (value !== raw) expanded.push(key);
    return value;
  }

  const values = {};
  for (const key of Object.keys(source)) setValue(values, key, resolve(key));
  return {
    values, expanded, unresolved, cycles,
    ok: unresolved.length === 0 && cycles.length === 0,
  };
}

/**
 * Generate a `.env.example` from a real `.env`: values are blanked (or
 * replaced by `options.placeholder`), while comments, blank lines, key
 * order and the `export` prefix are kept. Keys in `options.keep` keep
 * their value — use that only for non-secret settings. Secret values
 * never reach the output; duplicate keys collapse to the first.
 */
export function generateExample(text, options = {}) {
  const source = assertString(text).replace(/^﻿/, "");
  const keep = new Set(options.keep ?? []);
  const placeholder = options.placeholder ?? "";
  const parsed = parseEnv(source);
  const lines = source.split(/\r\n|\r|\n/);
  const starts = new Map(parsed.entries.map((entry) => [entry.line, entry]));
  const out = [];
  const seen = new Set();
  for (let i = 0; i < lines.length; i++) {
    const entry = starts.get(i + 1);
    if (!entry) {
      out.push(lines[i].trim());
      continue;
    }
    i = entry.endLine - 1;
    if (seen.has(entry.key)) continue;
    seen.add(entry.key);
    let value = placeholder;
    if (keep.has(entry.key)) {
      value = entry.quote === null && /^[^\s#"'`\\]*$/.test(entry.value)
        ? entry.value
        : quoteValue(entry.value);
    }
    const comment = entry.comment ? ` # ${entry.comment}` : "";
    out.push(`${entry.exported ? "export " : ""}${entry.key}=${value}${comment}`);
  }
  while (out.length && out[out.length - 1] === "") out.pop();
  return out.length ? out.join("\n") + "\n" : "";
}

export default {
  parseEnv,
  stringifyEnv,
  compareEnv,
  validateEnv,
  findSuspiciousSecrets,
  redactEnv,
  diffEnv,
  checkProduction,
  mergeEnv,
  inferSchema,
  expandEnv,
  generateExample,
};
