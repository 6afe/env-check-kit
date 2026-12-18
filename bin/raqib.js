#!/usr/bin/env node
/**
 * raqib CLI (formerly env-check-kit)
 *
 *   raqib check .env.example .env
 *   raqib validate .env [--schema schema.json]
 *   raqib redact .env
 *   raqib parse .env [--json] [--show-values]
 *   raqib secrets .env.example
 *   raqib expand .env | raqib example .env | raqib watch .env.example .env
 *
 * Exit codes: 0 = ok, 1 = problems found, 2 = usage / IO error.
 * Use "-" as a file name to read from stdin.
 */
import { readFileSync, watch } from "node:fs";
import { dirname, basename, resolve } from "node:path";
import {
  parseEnv,
  compareEnv,
  validateEnv,
  findSuspiciousSecrets,
  redactEnv,
  diffEnv,
  checkProduction,
  inferSchema,
  expandEnv,
  generateExample,
} from "../src/index.js";

const VERSION = "1.3.0";

const HELP = `raqib ${VERSION} — guard your .env before deploy (formerly env-check-kit)

Usage:
  raqib check <example> <actual> [--strict] [--json]
      Compare .env.example with .env; fail on missing/empty variables
      (and on extra variables with --strict).
  raqib validate <file> [--schema schema.json] [--json]
      Check parse errors and suspicious secrets; with --schema also
      validate types/required/enum/pattern from a JSON schema.
  raqib secrets <file> [--json]
      Warn about values that look like real committed secrets.
  raqib redact <file> [--keep KEY,KEY]
      Print the file with values masked, safe to share.
  raqib parse <file> [--json] [--show-values]
      List parsed keys (values masked unless --show-values).
  raqib diff <left> <right> [--json] [--reveal]
      Diff two environments (added/removed/changed); values masked
      unless --reveal. Exit 1 when they differ.
  raqib prod <file> [--require KEY,KEY] [--json]
      Production-readiness guard: required keys, placeholders, weak
      secrets, localhost/http URLs, debug flags, NODE_ENV.
  raqib schema <file>
      Print a validateEnv schema inferred from an existing .env.

  raqib expand <file> [--with-env] [--prefer-env] [--show-values] [--json]
      Resolve $VAR / \${VAR} / \${VAR:-default} references; fail on
      undefined or circular references. Names only unless --show-values.
  raqib example <file> [--keep KEY,KEY] [--placeholder TEXT]
      Print a .env.example made from <file>: values blanked, comments
      and layout kept.
  raqib watch <example> <actual> [--strict]
      Re-run check whenever either file changes (Ctrl+C to stop).

Use "-" to read a file from stdin.
Exit codes: 0 ok, 1 problems found, 2 usage/IO error.`;

function fail(message) {
  console.error(`error: ${message}`);
  process.exit(2);
}

function readInput(path) {
  try {
    return path === "-" ? readFileSync(0, "utf8") : readFileSync(path, "utf8");
  } catch (error) {
    fail(`cannot read ${path}: ${error.message}`);
  }
}

function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--schema" || arg === "--keep" || arg === "--require" || arg === "--placeholder") {
      if (i + 1 >= argv.length) fail(`${arg} needs a value`);
      flags[arg.slice(2)] = argv[++i];
    } else if (arg.startsWith("--")) {
      flags[arg.slice(2)] = true;
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function printSecretWarnings(warnings) {
  for (const warning of warnings) {
    const where = warning.key ? `${warning.key} (line ${warning.line})` : `line ${warning.line}`;
    console.log(`  [${warning.severity}] ${where}: ${warning.reason} — ${warning.preview}`);
  }
}

function runCheck(examplePath, actualPath, flags, read) {
  const exampleText = read(examplePath);
  const actualText = read(actualPath);
  const result = compareEnv(exampleText, actualText);
  const secrets = findSuspiciousSecrets(exampleText);
  const failed =
    result.missing.length > 0 ||
    result.empty.length > 0 ||
    secrets.length > 0 ||
    (flags.strict && result.extra.length > 0);
  if (flags.json) {
    console.log(JSON.stringify({ ...result, secrets, ok: !failed }, null, 2));
  } else {
    if (result.missing.length) {
      console.log(`Missing in ${actualPath}:\n${result.missing.map((k) => `  - ${k}`).join("\n")}`);
    }
    if (result.empty.length) {
      console.log(`Empty in ${actualPath}:\n${result.empty.map((k) => `  - ${k}`).join("\n")}`);
    }
    if (result.extra.length) {
      console.log(`Extra in ${actualPath} (not in ${examplePath}):\n${result.extra.map((k) => `  - ${k}`).join("\n")}`);
    }
    if (secrets.length) {
      console.log(`Suspicious secrets in ${examplePath}:`);
      printSecretWarnings(secrets);
    }
    console.log(failed ? "✗ env check failed" : "✓ env check passed");
  }
  return Boolean(failed);
}

const [command, ...rest] = process.argv.slice(2);

if (!command || command === "--help" || command === "-h" || command === "help") {
  console.log(HELP);
  process.exit(command ? 0 : 2);
}
if (command === "--version" || command === "-v") {
  console.log(VERSION);
  process.exit(0);
}

const { positional, flags } = parseArgs(rest);

switch (command) {
  case "check": {
    if (positional.length !== 2) fail("usage: raqib check <example> <actual>");
    process.exit(runCheck(positional[0], positional[1], flags, readInput) ? 1 : 0);
    break;
  }

  case "watch": {
    if (positional.length !== 2) fail("usage: raqib watch <example> <actual>");
    const [examplePath, actualPath] = positional;
    const soft = (path) => {
      try {
        return readFileSync(path, "utf8");
      } catch (error) {
        throw new Error(`cannot read ${path}: ${error.message}`);
      }
    };
    const run = () => {
      console.log(`\n[${new Date().toLocaleTimeString()}] checking ${actualPath}`);
      try {
        runCheck(examplePath, actualPath, flags, soft);
      } catch (error) {
        console.log(`error: ${error.message}`);
      }
    };
    run();
    let timer = null;
    const names = new Set([basename(examplePath), basename(actualPath)]);
    for (const dir of new Set([dirname(resolve(examplePath)), dirname(resolve(actualPath))])) {
      watch(dir, (_event, file) => {
        if (file && !names.has(String(file))) return;
        clearTimeout(timer);
        timer = setTimeout(run, 150);
      });
    }
    console.log("watching for changes (Ctrl+C to stop)");
    break;
  }

  case "expand": {
    if (positional.length !== 1) fail("usage: raqib expand <file>");
    const result = expandEnv(readInput(positional[0]), {
      env: flags["with-env"] || flags["prefer-env"] ? process.env : {},
      preferEnv: Boolean(flags["prefer-env"]),
    });
    const show = Boolean(flags["show-values"]);
    if (flags.json) {
      const values = {};
      for (const [key, value] of Object.entries(result.values)) {
        values[key] = show || value === "" ? value : "***";
      }
      console.log(JSON.stringify({ ...result, values }, null, 2));
    } else {
      for (const key of result.expanded) {
        console.log(`  expanded ${key}${show ? `=${result.values[key]}` : ""}`);
      }
      for (const { key, ref } of result.unresolved) {
        console.log(`  [error] ${key}: undefined reference ${ref}`);
      }
      for (const cycle of result.cycles) {
        console.log(`  [error] circular reference ${cycle.join(" -> ")}`);
      }
      console.log(result.ok ? "✓ all references resolve" : "✗ reference problems found");
    }
    process.exit(result.ok ? 0 : 1);
    break;
  }

  case "example": {
    if (positional.length !== 1) fail("usage: raqib example <file>");
    const keep = flags.keep ? String(flags.keep).split(",").filter(Boolean) : [];
    const placeholder = typeof flags.placeholder === "string" ? flags.placeholder : "";
    process.stdout.write(generateExample(readInput(positional[0]), { keep, placeholder }));
    process.exit(0);
    break;
  }

  case "validate": {
    if (positional.length !== 1) fail("usage: raqib validate <file> [--schema schema.json]");
    const text = readInput(positional[0]);
    const parsed = parseEnv(text);
    const secrets = findSuspiciousSecrets(parsed);
    let validation = null;
    if (flags.schema) {
      let schema;
      try {
        schema = JSON.parse(readInput(flags.schema));
      } catch (error) {
        fail(`cannot parse schema ${flags.schema}: ${error.message}`);
      }
      validation = validateEnv(parsed.values, schema);
    }
    const failed =
      parsed.errors.length > 0 ||
      secrets.length > 0 ||
      (validation !== null && !validation.valid);
    if (flags.json) {
      console.log(JSON.stringify({
        parseErrors: parsed.errors,
        duplicates: parsed.duplicates,
        secrets,
        validation: validation
          ? { valid: validation.valid, errors: validation.errors }
          : null,
        ok: !failed,
      }, null, 2));
    } else {
      for (const error of parsed.errors) {
        console.log(`  parse error line ${error.line}: ${error.message}`);
      }
      for (const key of parsed.duplicates) {
        console.log(`  warning: duplicate key ${key} (last value wins)`);
      }
      if (secrets.length) {
        console.log("Suspicious secrets:");
        printSecretWarnings(secrets);
      }
      if (validation) {
        for (const error of validation.errors) {
          console.log(`  ${error.name}: ${error.message}`);
        }
      }
      console.log(failed ? "✗ validation failed" : "✓ validation passed");
    }
    process.exit(failed ? 1 : 0);
    break;
  }

  case "secrets": {
    if (positional.length !== 1) fail("usage: raqib secrets <file>");
    const warnings = findSuspiciousSecrets(readInput(positional[0]));
    if (flags.json) {
      console.log(JSON.stringify(warnings, null, 2));
    } else if (warnings.length) {
      printSecretWarnings(warnings);
      console.log(`✗ ${warnings.length} suspicious secret(s) found`);
    } else {
      console.log("✓ no suspicious secrets found");
    }
    process.exit(warnings.length ? 1 : 0);
    break;
  }

  case "redact": {
    if (positional.length !== 1) fail("usage: raqib redact <file>");
    const keep = flags.keep ? String(flags.keep).split(",").filter(Boolean) : [];
    process.stdout.write(redactEnv(readInput(positional[0]), { keep }));
    process.exit(0);
    break;
  }

  case "parse": {
    if (positional.length !== 1) fail("usage: raqib parse <file>");
    const parsed = parseEnv(readInput(positional[0]));
    const show = Boolean(flags["show-values"]);
    if (flags.json) {
      const values = {};
      for (const [key, value] of Object.entries(parsed.values)) {
        values[key] = show || value === "" ? value : "***";
      }
      console.log(JSON.stringify({
        values,
        entries: parsed.entries.map((entry) => ({
          ...entry,
          value: show || entry.value === "" ? entry.value : "***",
        })),
        comments: parsed.comments,
        duplicates: parsed.duplicates,
        errors: parsed.errors,
      }, null, 2));
    } else {
      for (const entry of parsed.entries) {
        const shown = entry.value === "" ? "(empty)" : show ? entry.value : "***";
        console.log(`${entry.key}=${shown}  # line ${entry.line}`);
      }
      for (const error of parsed.errors) {
        console.log(`parse error line ${error.line}: ${error.message}`);
      }
    }
    process.exit(parsed.errors.length ? 1 : 0);
    break;
  }

  case "diff": {
    if (positional.length !== 2) fail("usage: raqib diff <left> <right>");
    const result = diffEnv(readInput(positional[0]), readInput(positional[1]), {
      reveal: Boolean(flags.reveal),
    });
    if (flags.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      for (const { key } of result.added) console.log(`  + ${key} (only in ${positional[1]})`);
      for (const { key } of result.removed) console.log(`  - ${key} (only in ${positional[0]})`);
      for (const entry of result.changed) {
        console.log(flags.reveal
          ? `  ~ ${entry.key}: ${entry.from} -> ${entry.to}`
          : `  ~ ${entry.key}: ${entry.fromPreview} -> ${entry.toPreview}`);
      }
      console.log(result.ok
        ? "✓ environments are identical"
        : `✗ ${result.summary.added} added, ${result.summary.removed} removed, ${result.summary.changed} changed`);
    }
    process.exit(result.ok ? 0 : 1);
    break;
  }

  case "prod": {
    if (positional.length !== 1) fail("usage: raqib prod <file> [--require KEY,KEY]");
    const required = flags.require ? String(flags.require).split(",").filter(Boolean) : [];
    const result = checkProduction(readInput(positional[0]), { required });
    if (flags.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      for (const issue of result.errors) console.log(`  [error] ${issue.name}: ${issue.message}`);
      for (const issue of result.warnings) console.log(`  [warn] ${issue.name}: ${issue.message}`);
      console.log(result.ok ? "✓ production check passed" : "✗ production check failed");
    }
    process.exit(result.ok ? 0 : 1);
    break;
  }

  case "schema": {
    if (positional.length !== 1) fail("usage: raqib schema <file>");
    console.log(JSON.stringify(inferSchema(readInput(positional[0])), null, 2));
    process.exit(0);
    break;
  }

  default:
    console.error(`error: unknown command "${command}"\n`);
    console.log(HELP);
    process.exit(2);
}
