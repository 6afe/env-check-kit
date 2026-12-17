/**
 * env-check-kit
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
 *   entries: Array<{key: string, value: string, line: number,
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
          exported: Boolean(bare[1]), quote: null, comment: null,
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

export default {
  parseEnv,
  stringifyEnv,
  compareEnv,
  validateEnv,
  findSuspiciousSecrets,
  redactEnv,
};
