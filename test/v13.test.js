import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, appendFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expandEnv, generateExample, parseEnv } from "../src/index.js";

const BIN = fileURLToPath(new URL("../bin/raqib.js", import.meta.url));

test("expandEnv: $VAR, ${VAR}, chained and escaped references", () => {
  const r = expandEnv("HOST=db.local\nPORT=5432\nURL=pg://${HOST}:$PORT/app\nFULL=${URL}?ssl=1\nLIT=\\$HOST\n");
  assert.equal(r.values.URL, "pg://db.local:5432/app");
  assert.equal(r.values.FULL, "pg://db.local:5432/app?ssl=1");
  assert.equal(r.values.LIT, "$HOST");
  assert.equal(r.ok, true);
  assert.deepEqual(r.expanded, ["URL", "FULL", "LIT"]);
});

test("expandEnv: defaults, single quotes and external env", () => {
  const r = expandEnv("A=${MISSING:-fallback}\nB=${EMPTY:-d1}\nC=${EMPTY-d2}\nEMPTY=\nS='${A}'\nE=${FROM_ENV}\n", {
    env: { FROM_ENV: "ext" },
  });
  assert.equal(r.values.A, "fallback");
  assert.equal(r.values.B, "d1");
  assert.equal(r.values.C, "");
  assert.equal(r.values.S, "${A}");
  assert.equal(r.values.E, "ext");
  assert.equal(r.ok, true);
  const pref = expandEnv("X=file\nY=$X", { env: { X: "env" }, preferEnv: true });
  assert.equal(pref.values.Y, "env");
});

test("expandEnv: reports unresolved and circular refs without echoing values", () => {
  const r = expandEnv("A=${B}\nB=${A}\nC=${NOPE}\nSECRET=hunter2-fake\nD=$SECRET\n");
  assert.equal(r.ok, false);
  assert.deepEqual(r.unresolved, [{ key: "C", ref: "NOPE" }]);
  assert.equal(r.cycles.length, 1);
  assert.deepEqual(r.cycles[0].slice(0, 1), r.cycles[0].slice(-1));
  assert.ok(!JSON.stringify({ u: r.unresolved, c: r.cycles }).includes("hunter2"));
  assert.equal(expandEnv("A=$A").cycles.length, 1);
});

test("expandEnv: accepts objects, Maps and parse results; safe with __proto__", () => {
  assert.equal(expandEnv({ A: "1", B: "$A" }).values.B, "1");
  assert.equal(expandEnv(new Map([["A", "1"], ["B", "${A}"]])).values.B, "1");
  assert.equal(expandEnv(parseEnv("A=1\nB=${A}")).values.B, "1");
  const r = expandEnv("__proto__=x\nA=$__proto__\n");
  assert.equal(Object.getPrototypeOf(r.values), Object.prototype);
});

test("generateExample: blanks values, keeps comments, layout and export", () => {
  const out = generateExample(
    '# Database\nexport DB_PASS=fake-pass # required\n\nPEM="line1\nline2"\nPORT=8080\nDB_PASS=dup\n',
    { keep: ["PORT"] },
  );
  assert.equal(out, "# Database\nexport DB_PASS= # required\n\nPEM=\nPORT=8080\n");
  assert.ok(!out.includes("fake-pass") && !out.includes("line1"));
  assert.equal(generateExample("A=1\r\nB=2\r\n", { placeholder: "changeme" }), "A=changeme\nB=changeme\n");
  assert.equal(generateExample(""), "");
});

test("generateExample: output is accepted by compareEnv against the source", async () => {
  const { compareEnv } = await import("../src/index.js");
  const src = "A=1\nB=two words\nexport C=3\n";
  const ex = generateExample(src);
  assert.deepEqual(compareEnv(ex, src), { missing: [], extra: [], empty: [], ok: true });
});

test("parseEnv: entries carry endLine for multiline values", () => {
  const { entries } = parseEnv('A="x\ny\nz"\nB=1\n');
  assert.deepEqual(entries.map((e) => [e.line, e.endLine]), [[1, 3], [4, 4]]);
});

test("CLI expand / example", () => {
  const dir = mkdtempSync(join(tmpdir(), "raqib-"));
  const ok = join(dir, "ok.env");
  const bad = join(dir, "bad.env");
  writeFileSync(ok, "A=top-secret-fake\nB=${A}-x\n");
  writeFileSync(bad, "A=${NOPE}\n");
  const run = (...args) => spawnSync("node", [BIN, ...args], { encoding: "utf8" });
  const good = run("expand", ok);
  assert.equal(good.status, 0);
  assert.ok(!good.stdout.includes("top-secret-fake"));
  assert.match(run("expand", ok, "--show-values").stdout, /B=top-secret-fake-x/);
  const masked = JSON.parse(run("expand", ok, "--json").stdout);
  assert.equal(masked.values.B, "***");
  const broken = run("expand", bad);
  assert.equal(broken.status, 1);
  assert.match(broken.stdout, /undefined reference NOPE/);
  const ex = run("example", ok, "--keep", "B");
  assert.equal(ex.status, 0);
  assert.equal(ex.stdout, "A=\nB=${A}-x\n");
  assert.equal(run("example").status, 2);
});

test("CLI watch re-runs check when the file changes", async () => {
  const dir = mkdtempSync(join(tmpdir(), "raqib-"));
  const example = join(dir, ".env.example");
  const actual = join(dir, ".env");
  writeFileSync(example, "A=\nB=\n");
  writeFileSync(actual, "A=1\n");
  const child = spawn("node", [BIN, "watch", example, actual], { stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  child.stdout.on("data", (d) => { out += d; });
  const until = (re, ms = 8000) => new Promise((resolve, reject) => {
    const t0 = Date.now();
    const tick = () => {
      if (re.test(out)) return resolve();
      if (Date.now() - t0 > ms) return reject(new Error("timeout, output: " + out));
      setTimeout(tick, 50);
    };
    tick();
  });
  try {
    await until(/env check failed/);
    await until(/watching for changes/);
    appendFileSync(actual, "B=2\n");
    await until(/env check passed/);
  } finally {
    child.kill();
  }
});
