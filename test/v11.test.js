import { test } from "node:test";
import assert from "node:assert/strict";
import {
  parseEnv, validateEnv, findSuspiciousSecrets, compareEnv,
} from "../src/index.js";

test("new schema types: integer, json, list", () => {
  const { valid, values, errors } = validateEnv(
    { WORKERS: "4", FLAGS: '{"beta":true}', HOSTS: "a.com, b.com,,c.com" },
    { WORKERS: { type: "integer" }, FLAGS: { type: "json" }, HOSTS: { type: "list" } },
  );
  assert.equal(valid, true, JSON.stringify(errors));
  assert.equal(values.WORKERS, 4);
  assert.deepEqual(values.FLAGS, { beta: true });
  assert.deepEqual(values.HOSTS, ["a.com", "b.com", "c.com"]);
  assert.equal(validateEnv({ N: "4.5" }, { N: { type: "integer" } }).valid, false);
  assert.equal(validateEnv({ J: "{nope" }, { J: { type: "json" } }).valid, false);
});

test("min/max/minLength constraints and allowUnknown:false", () => {
  assert.equal(validateEnv({ PORT: "80" },
    { PORT: { type: "port", min: 1024 } }).valid, false);
  assert.equal(validateEnv({ KEY: "short" },
    { KEY: { minLength: 16 } }).valid, false);
  const strict = validateEnv({ A: "1", EXTRA: "x" }, { A: {} },
    { allowUnknown: false });
  assert.equal(strict.valid, false);
  assert.match(strict.errors[0].message, /unknown/);
});

test("global-flag pattern does not flip between calls", () => {
  const schema = { CODE: { pattern: /^abc$/g } };
  assert.equal(validateEnv({ CODE: "abc" }, schema).valid, true);
  assert.equal(validateEnv({ CODE: "abc" }, schema).valid, true);
});

test("__proto__ key is an own property, not prototype pollution", () => {
  const { values } = parseEnv("__proto__=polluted\nA=1\n");
  assert.equal(Object.hasOwn(values, "__proto__"), true);
  assert.equal(values["__proto__"], "polluted");
  assert.equal({}.polluted, undefined);
  assert.deepEqual(compareEnv("__proto__=x\n", "A=1\n").missing, ["__proto__"]);
});

test("detects Anthropic and Hugging Face tokens", () => {
  const text = [
    "ANTHROPIC_API_KEY=sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789",
    "HF_TOKEN=hf_abcdefghijklmnopqrstuvwxyz012345",
  ].join("\n");
  const warnings = findSuspiciousSecrets(text);
  assert.equal(warnings.length, 2);
  assert.match(warnings[0].reason, /Anthropic/);
  assert.match(warnings[1].reason, /Hugging Face/);
});
