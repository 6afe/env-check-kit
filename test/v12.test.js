import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  diffEnv,
  checkProduction,
  mergeEnv,
  inferSchema,
  validateEnv,
} from "../src/index.js";

test("diffEnv reports added/removed/changed with masked values", () => {
  const diff = diffEnv("A=1\nB=secretvalue123\nC=x\n", "A=1\nB=othersecret456\nD=y\n");
  assert.equal(diff.ok, false);
  assert.deepEqual(diff.summary, { added: 1, removed: 1, changed: 1, unchanged: 1 });
  assert.equal(diff.added[0].key, "D");
  assert.equal(diff.removed[0].key, "C");
  assert.equal(diff.changed[0].key, "B");
  assert.ok(!JSON.stringify(diff).includes("secretvalue123"));
  assert.ok(!JSON.stringify(diff).includes("othersecret456"));

  const revealed = diffEnv("A=1\n", "A=2\n", { reveal: true });
  assert.deepEqual(revealed.changed, [{ key: "A", from: "1", to: "2" }]);
  assert.equal(diffEnv("A=1\n", "A=1\n").ok, true);
});

test("checkProduction catches the classic deploy killers", () => {
  const result = checkProduction(
    [
      "NODE_ENV=development",
      "DATABASE_URL=postgres://app:password@localhost:5432/app",
      "API_KEY=short",
      "DEBUG=true",
      "APP_URL=http://app.internal",
      "SESSION_SECRET=changeme",
    ].join("\n"),
    { required: ["DATABASE_URL", "STRIPE_KEY"] },
  );
  assert.equal(result.ok, false);
  const codes = result.errors.map((e) => e.code);
  assert.ok(codes.includes("required-missing")); // STRIPE_KEY
  assert.ok(codes.includes("localhost-url"));
  assert.ok(codes.includes("weak-url-password"));
  assert.ok(codes.includes("weak-secret")); // API_KEY=short
  assert.ok(codes.includes("placeholder")); // SESSION_SECRET=changeme
  const warnCodes = result.warnings.map((w) => w.code);
  assert.ok(warnCodes.includes("node-env"));
  assert.ok(warnCodes.includes("debug-on"));
  assert.ok(warnCodes.includes("http-url"));
  assert.ok(!JSON.stringify(result).includes("password@localhost"));

  const clean = checkProduction(
    "NODE_ENV=production\nDATABASE_URL=postgres://app:s3cure-long-password@db.internal:5432/app\nAPI_KEY=abcdefghijklmnop\n",
    { requiredInProd: ["DATABASE_URL", "API_KEY"] },
  );
  assert.deepEqual(clean, { ok: true, errors: [], warnings: [] });
});

test("mergeEnv layers sources, later wins, with provenance", () => {
  const merged = mergeEnv("A=1\nB=2\n", { B: "3", C: "4" }, "C=5\n");
  assert.deepEqual(merged.values, { A: "1", B: "3", C: "5" });
  assert.deepEqual(merged.overridden, ["B", "C"]);
  assert.deepEqual(merged.sources, { A: 0, B: 1, C: 2 });
  assert.throws(() => mergeEnv(), /at least one source/);
});

test("inferSchema guesses types and round-trips through validateEnv", () => {
  const text = [
    "PORT=8080",
    "DATABASE_URL=postgres://app:secret@db.internal/app",
    "APP_URL=https://app.example.org",
    "DEBUG=true",
    "RATIO=0.5",
    "COUNT=3",
    "EMAIL=ops@company.sa",
    "TAGS=a,b,c",
    "API_KEY=abcdefghijklmnop",
    "EMPTY=",
  ].join("\n");
  const schema = inferSchema(text);
  assert.equal(schema.PORT.type, "port");
  assert.equal(schema.DATABASE_URL.type, "url");
  assert.equal(schema.APP_URL.type, "url");
  assert.equal(schema.DEBUG.type, "boolean");
  assert.equal(schema.RATIO.type, "number");
  assert.equal(schema.COUNT.type, "integer");
  assert.equal(schema.EMAIL.type, "email");
  assert.equal(schema.TAGS.type, "list");
  assert.equal(schema.API_KEY.minLength, 16);
  assert.equal(schema.EMPTY.required, undefined);
  assert.ok(!JSON.stringify(schema).includes("abcdefghijklmnop"));
  assert.equal(validateEnv(text, schema).valid, true);
});

test("raqib CLI: diff, prod, schema, legacy alias", () => {
  const bin = fileURLToPath(new URL("../bin/raqib.js", import.meta.url));
  const legacy = fileURLToPath(new URL("../bin/env-check-kit.js", import.meta.url));
  const dir = mkdtempSync(join(tmpdir(), "raqib-"));
  const left = join(dir, "a.env");
  const right = join(dir, "b.env");
  writeFileSync(left, "A=1\nB=2\n");
  writeFileSync(right, "A=1\nB=3\nC=4\n");

  assert.throws(
    () => execFileSync("node", [bin, "diff", left, right], { encoding: "utf8" }),
    (error) => /\+ C/.test(error.stdout) && /~ B/.test(error.stdout),
  );
  const prod = join(dir, "prod.env");
  writeFileSync(prod, "NODE_ENV=production\nAPI_KEY=abcdefghijklmnop\n");
  const out = execFileSync("node", [bin, "prod", prod, "--require", "API_KEY"], { encoding: "utf8" });
  assert.match(out, /production check passed/);
  const schema = JSON.parse(execFileSync("node", [bin, "schema", prod], { encoding: "utf8" }));
  assert.equal(schema.API_KEY.minLength, 16);
  assert.equal(execFileSync("node", [legacy, "--version"], { encoding: "utf8" }).trim(), "1.3.0");
});
