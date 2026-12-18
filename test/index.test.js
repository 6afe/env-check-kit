import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  parseEnv,
  stringifyEnv,
  compareEnv,
  validateEnv,
  findSuspiciousSecrets,
  redactEnv,
} from "../src/index.js";

// ---------- parseEnv ----------

test("parses basic assignments preserving order", () => {
  const { values, entries } = parseEnv("A=1\nB=two\nC=\n");
  assert.deepEqual(values, { A: "1", B: "two", C: "" });
  assert.deepEqual(entries.map((e) => e.key), ["A", "B", "C"]);
  assert.deepEqual(entries.map((e) => e.line), [1, 2, 3]);
});

test("handles export prefix and surrounding whitespace", () => {
  const { values, entries } = parseEnv("export  A = hello \n  B=world\n");
  assert.equal(values.A, "hello");
  assert.equal(entries[0].exported, true);
  assert.equal(values.B, "world");
});

test("collects standalone comments and ignores blank lines", () => {
  const { comments, entries } = parseEnv("# top\n\nA=1\n# second\n");
  assert.deepEqual(comments, [
    { line: 1, text: "top" },
    { line: 4, text: "second" },
  ]);
  assert.equal(entries.length, 1);
});

test("inline comments are stripped from unquoted values", () => {
  const { values, entries } = parseEnv("A=hello # greeting\nB=value#not-comment\n");
  assert.equal(values.A, "hello");
  assert.equal(entries[0].comment, "greeting");
  assert.equal(values.B, "value#not-comment");
});

test("single quotes are literal, double quotes process escapes", () => {
  const { values } = parseEnv("A='a\\nb $HOME'\nB=\"a\\nb\\t\\\"q\\\"\"\n");
  assert.equal(values.A, "a\\nb $HOME");
  assert.equal(values.B, 'a\nb\t"q"');
});

test("quoted values keep # and spaces", () => {
  const { values } = parseEnv('A="hello # world" # trailing\n');
  assert.equal(values.A, "hello # world");
});

test("multiline double-quoted values", () => {
  const { values, entries } = parseEnv('KEY="line1\nline2"\nNEXT=ok\n');
  assert.equal(values.KEY, "line1\nline2");
  assert.equal(values.NEXT, "ok");
  assert.equal(entries[1].line, 3);
});

test("multiline single-quoted values (e.g. PEM blocks)", () => {
  const text = "CERT='-----BEGIN-----\nfakefakefake\n-----END-----'\nA=1\n";
  const { values } = parseEnv(text);
  assert.match(values.CERT, /BEGIN/);
  assert.equal(values.A, "1");
});

test("CRLF and BOM are handled", () => {
  const { values } = parseEnv("\uFEFFA=1\r\nB=2\r\n");
  assert.deepEqual(values, { A: "1", B: "2" });
});

test("duplicate keys: last wins and is reported", () => {
  const { values, duplicates, entries } = parseEnv("A=1\nA=2\n");
  assert.equal(values.A, "2");
  assert.deepEqual(duplicates, ["A"]);
  assert.equal(entries.length, 2);
});

test("invalid lines are reported with line numbers, without echoing content", () => {
  const { errors, values } = parseEnv("A=1\nthis is not valid !!!\nB=2\n");
  assert.equal(errors.length, 1);
  assert.equal(errors[0].line, 2);
  assert.deepEqual(values, { A: "1", B: "2" });
});

test("unterminated quote is an error", () => {
  const { errors } = parseEnv('A="never closed\n');
  assert.equal(errors.length, 1);
  assert.match(errors[0].message, /unterminated/);
});

test("bare key gets an empty value; values may contain =", () => {
  const { values } = parseEnv("EMPTY\nURL=postgres://u:p@host/db?x=1\n");
  assert.equal(values.EMPTY, "");
  assert.equal(values.URL, "postgres://u:p@host/db?x=1");
});

test("parseEnv rejects non-strings", () => {
  assert.throws(() => parseEnv(null), TypeError);
});

// ---------- stringifyEnv ----------

test("stringifyEnv quotes only when needed", () => {
  const text = stringifyEnv({ A: "simple", B: "has space", C: "", D: "a#b" });
  assert.equal(text, 'A=simple\nB="has space"\nC=\nD="a#b"\n');
});

test("stringifyEnv round-trips through parseEnv", () => {
  const original = {
    PLAIN: "abc-123",
    SPACES: "hello world",
    NEWLINE: "a\nb",
    QUOTE: 'say "hi"',
    EMPTY: "",
    URL: "https://example.com/?a=1&b=2",
  };
  assert.deepEqual(parseEnv(stringifyEnv(original)).values, original);
});

test("stringifyEnv accepts a Map and entries, rejects bad keys", () => {
  assert.equal(stringifyEnv(new Map([["A", "1"]])), "A=1\n");
  assert.equal(stringifyEnv([{ key: "B", value: "2" }]), "B=2\n");
  assert.throws(() => stringifyEnv({ "bad key": "x" }), TypeError);
});

// ---------- compareEnv ----------

test("compareEnv finds missing, extra and empty", () => {
  const example = "A=\nB=\nC=\n";
  const actual = "A=1\nB=\nD=surprise\n";
  const result = compareEnv(example, actual);
  assert.deepEqual(result.missing, ["C"]);
  assert.deepEqual(result.extra, ["D"]);
  assert.deepEqual(result.empty, ["B"]);
  assert.equal(result.ok, false);
});

test("compareEnv ok when everything is present and filled", () => {
  const result = compareEnv("A=\nB=\n", "A=1\nB=2\nEXTRA=x\n");
  assert.equal(result.ok, true);
  assert.deepEqual(result.extra, ["EXTRA"]);
});

test("compareEnv accepts objects and parse results", () => {
  assert.deepEqual(compareEnv({ A: "" }, parseEnv("A=1\n")).missing, []);
});

// ---------- validateEnv ----------

test("validateEnv coerces number, boolean and port", () => {
  const { valid, values } = validateEnv(
    { PORT: "8080", DEBUG: "yes", RATIO: "1.5" },
    {
      PORT: { type: "port", required: true },
      DEBUG: { type: "boolean", default: false },
      RATIO: { type: "number" },
    },
  );
  assert.equal(valid, true);
  assert.strictEqual(values.PORT, 8080);
  assert.strictEqual(values.DEBUG, true);
  assert.strictEqual(values.RATIO, 1.5);
});

test("validateEnv applies defaults for missing and empty", () => {
  const { valid, values } = validateEnv(
    { HOST: "" },
    { HOST: { default: "localhost" }, PORT: { type: "port", default: 3000 } },
  );
  assert.equal(valid, true);
  assert.equal(values.HOST, "localhost");
  assert.strictEqual(values.PORT, 3000);
});

test("validateEnv reports required missing/empty without echoing values", () => {
  const { valid, errors } = validateEnv(
    { B: "" },
    { A: { required: true }, B: { required: true } },
  );
  assert.equal(valid, false);
  assert.deepEqual(errors.map((e) => e.name), ["A", "B"]);
});

test("validateEnv validates url and email, url coerces to URL", () => {
  const ok = validateEnv(
    { APP_URL: "https://example.com", ADMIN: "a@b.co" },
    { APP_URL: { type: "url" }, ADMIN: { type: "email" } },
  );
  assert.equal(ok.valid, true);
  assert.ok(ok.values.APP_URL instanceof URL);
  const bad = validateEnv(
    { APP_URL: "not a url", ADMIN: "nope" },
    { APP_URL: { type: "url" }, ADMIN: { type: "email" } },
  );
  assert.equal(bad.valid, false);
  assert.equal(bad.errors.length, 2);
});

test("validateEnv enforces enum and pattern", () => {
  const schema = {
    NODE_ENV: { enum: ["development", "test", "production"] },
    REGION: { pattern: /^[a-z]{2}-[a-z]+-\d$/ },
  };
  assert.equal(validateEnv({ NODE_ENV: "production", REGION: "eu-west-1" }, schema).valid, true);
  const bad = validateEnv({ NODE_ENV: "staging", REGION: "moon" }, schema);
  assert.equal(bad.valid, false);
  assert.equal(bad.errors.length, 2);
});

test("validateEnv rejects bad numbers, booleans and ports", () => {
  const { valid, errors } = validateEnv(
    { N: "abc", B: "maybe", P: "99999" },
    { N: { type: "number" }, B: { type: "boolean" }, P: { type: "port" } },
  );
  assert.equal(valid, false);
  assert.equal(errors.length, 3);
});

test("validateEnv passes through unknown keys", () => {
  const { values } = validateEnv({ OTHER: "x" }, { A: { default: "1" } });
  assert.equal(values.OTHER, "x");
  assert.equal(values.A, "1");
});

// ---------- findSuspiciousSecrets ----------
// All secret-looking strings below are obviously fake test fixtures.

test("detects known token prefixes", () => {
  const text = [
    "OPENAI=sk-fakefakefakefakefake1234",
    "GH=ghp_fakefakefakefakefakefake123456",
    "AWS=AKIAFAKEFAKEFAKEFAKE",
    "SLACK=xoxb-fakefakefake",
  ].join("\n");
  const warnings = findSuspiciousSecrets(text);
  assert.equal(warnings.length, 4);
  assert.ok(warnings.every((w) => w.severity === "high"));
  assert.deepEqual(warnings.map((w) => w.line), [1, 2, 3, 4]);
});

test("detects private keys and JWTs", () => {
  const text =
    "KEY='-----BEGIN PRIVATE KEY-----'\n" +
    "JWT=eyJfakefakefake.eyJfakefakefake.fakefake\n";
  const warnings = findSuspiciousSecrets(text);
  assert.equal(warnings.length, 2);
});

test("detects high-entropy values", () => {
  const warnings = findSuspiciousSecrets(
    "SESSION=aB3xK9mQ7wZ2pL5nR8tY4vC6dF1gH0jK\n",
  );
  assert.equal(warnings.length, 1);
  assert.equal(warnings[0].severity, "medium");
});

test("flags long values under secret-sounding keys", () => {
  const warnings = findSuspiciousSecrets("DB_PASSWORD=correcthorsebatterystaple\n");
  assert.equal(warnings.length, 1);
  assert.equal(warnings[0].key, "DB_PASSWORD");
});

test("placeholders and normal values are not flagged", () => {
  const text = [
    "API_KEY=your-api-key-here",
    "TOKEN=<paste-token>",
    "SECRET=changeme",
    "NODE_ENV=production",
    "PORT=3000",
    "APP_URL=https://example.com/some/long/path/here",
    "EMPTY=",
  ].join("\n");
  assert.deepEqual(findSuspiciousSecrets(text), []);
});

test("warnings never echo the full secret value", () => {
  const secret = "sk-fakefakefakefakefake1234";
  const [warning] = findSuspiciousSecrets(`K=${secret}\n`);
  assert.ok(!JSON.stringify(warning).includes(secret));
  assert.match(warning.preview, /chars\)$/);
});

test("secrets inside comments are flagged", () => {
  const warnings = findSuspiciousSecrets(
    "# old key: ghp_fakefakefakefakefakefake123456\nA=1\n",
  );
  assert.equal(warnings.length, 1);
  assert.equal(warnings[0].key, null);
  assert.equal(warnings[0].line, 1);
});

// ---------- redactEnv ----------

test("redactEnv masks values, keeps comments and structure", () => {
  const text = "# config\nexport A=secret1\nB=\n\nC=hello world\n";
  assert.equal(
    redactEnv(text),
    "# config\nexport A=***\nB=\n\nC=***\n",
  );
});

test("redactEnv masks multiline values without leaking continuation lines", () => {
  const text = "KEY='line-one-secret\nline-two-secret'\nA=1\n";
  const redacted = redactEnv(text);
  assert.ok(!redacted.includes("secret"));
  assert.equal(redacted, "KEY=***\nA=***\n");
});

test("redactEnv keep list leaves named keys visible", () => {
  const redacted = redactEnv("NODE_ENV=production\nTOKEN=abc123\n", {
    keep: ["NODE_ENV"],
  });
  assert.equal(redacted, "NODE_ENV=production\nTOKEN=***\n");
});

test("redactEnv replaces unparseable lines", () => {
  const redacted = redactEnv("A=1\nthis might be a secret !!!\n");
  assert.ok(!redacted.includes("secret !!!"));
  assert.match(redacted, /redacted unparseable/);
});

// ---------- CLI ----------

const CLI = fileURLToPath(new URL("../bin/env-check-kit.js", import.meta.url));

function tempEnvFiles(files) {
  const dir = mkdtempSync(join(tmpdir(), "env-check-kit-"));
  const paths = {};
  for (const [name, content] of Object.entries(files)) {
    paths[name] = join(dir, name);
    writeFileSync(paths[name], content);
  }
  return paths;
}

function runCli(args, input) {
  return spawnSync("node", [CLI, ...args], { encoding: "utf8", input });
}

test("CLI check passes when env is complete", () => {
  const { example, actual } = tempEnvFiles({
    example: "A=\nB=\n",
    actual: "A=1\nB=2\n",
  });
  const result = runCli(["check", example, actual]);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /passed/);
});

test("CLI check fails on missing and empty, exit 1", () => {
  const { example, actual } = tempEnvFiles({
    example: "A=\nB=\nC=\n",
    actual: "A=1\nB=\n",
  });
  const result = runCli(["check", example, actual]);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /Missing/);
  assert.match(result.stdout, /C/);
  assert.match(result.stdout, /Empty/);
});

test("CLI check --strict fails on extra, --json is parseable", () => {
  const { example, actual } = tempEnvFiles({
    example: "A=\n",
    actual: "A=1\nEXTRA=x\n",
  });
  assert.equal(runCli(["check", example, actual]).status, 0);
  assert.equal(runCli(["check", example, actual, "--strict"]).status, 1);
  const json = runCli(["check", example, actual, "--json"]);
  assert.deepEqual(JSON.parse(json.stdout).extra, ["EXTRA"]);
});

test("CLI check flags secrets committed in the example file", () => {
  const { example, actual } = tempEnvFiles({
    example: "API_KEY=sk-fakefakefakefakefake1234\n",
    actual: "API_KEY=sk-fakefakefakefakefake1234\n",
  });
  const result = runCli(["check", example, actual]);
  assert.equal(result.status, 1);
  assert.ok(!result.stdout.includes("sk-fakefakefakefakefake1234"));
});

test("CLI validate with a JSON schema", () => {
  const { env, schema } = tempEnvFiles({
    env: "PORT=notaport\n",
    schema: JSON.stringify({ PORT: { type: "port", required: true } }),
  });
  const result = runCli(["validate", env, "--schema", schema]);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /PORT/);
});

test("CLI validate passes a clean file", () => {
  const { env } = tempEnvFiles({ env: "A=1\nB=hello\n" });
  assert.equal(runCli(["validate", env]).status, 0);
});

test("CLI redact masks values and supports --keep", () => {
  const { env } = tempEnvFiles({ env: "NODE_ENV=production\nTOKEN=abc123\n" });
  const out = execFileSync("node", [CLI, "redact", env, "--keep", "NODE_ENV"], {
    encoding: "utf8",
  });
  assert.equal(out, "NODE_ENV=production\nTOKEN=***\n");
});

test("CLI parse masks values by default, --show-values reveals", () => {
  const { env } = tempEnvFiles({ env: "TOKEN=abc123\n" });
  const masked = runCli(["parse", env]);
  assert.ok(!masked.stdout.includes("abc123"));
  const shown = runCli(["parse", env, "--show-values"]);
  assert.match(shown.stdout, /abc123/);
});

test("CLI reads stdin with - and errors exit 2 on missing files", () => {
  const redacted = runCli(["redact", "-"], "A=secret\n");
  assert.equal(redacted.stdout, "A=***\n");
  assert.equal(runCli(["check", "/nonexistent/a", "/nonexistent/b"]).status, 2);
  assert.equal(runCli(["bogus-command"]).status, 2);
});

test("CLI secrets command exit codes", () => {
  const { clean, dirty } = tempEnvFiles({
    clean: "API_KEY=your-key-here\n",
    dirty: "API_KEY=ghp_fakefakefakefakefakefake123456\n",
  });
  assert.equal(runCli(["secrets", clean]).status, 0);
  assert.equal(runCli(["secrets", dirty]).status, 1);
});
