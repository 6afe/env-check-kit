#!/usr/bin/env node
/**
 * env-check-kit CLI
 *
 *   env-check-kit check .env.example .env
 *   env-check-kit validate .env [--schema schema.json]
 *   env-check-kit redact .env
 *   env-check-kit parse .env [--json] [--show-values]
 *   env-check-kit secrets .env.example
 *
 * Exit codes: 0 = ok, 1 = problems found, 2 = usage / IO error.
 * Use "-" as a file name to read from stdin.
 */
import { readFileSync } from "node:fs";
import {
  parseEnv,
  compareEnv,
  validateEnv,
  findSuspiciousSecrets,
  redactEnv,
} from "../src/index.js";

const VERSION = "1.1.0";

const HELP = `env-check-kit ${VERSION} — validate .env files before deploy

Usage:
  env-check-kit check <example> <actual> [--strict] [--json]
      Compare .env.example with .env; fail on missing/empty variables
      (and on extra variables with --strict).
  env-check-kit validate <file> [--schema schema.json] [--json]
      Check parse errors and suspicious secrets; with --schema also
      validate types/required/enum/pattern from a JSON schema.
  env-check-kit secrets <file> [--json]
      Warn about values that look like real committed secrets.
  env-check-kit redact <file> [--keep KEY,KEY]
      Print the file with values masked, safe to share.
  env-check-kit parse <file> [--json] [--show-values]
      List parsed keys (values masked unless --show-values).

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
    if (arg === "--schema" || arg === "--keep") {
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
    if (positional.length !== 2) fail("usage: env-check-kit check <example> <actual>");
    const [examplePath, actualPath] = positional;
    const exampleText = readInput(examplePath);
    const actualText = readInput(actualPath);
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
    process.exit(failed ? 1 : 0);
    break;
  }

  case "validate": {
    if (positional.length !== 1) fail("usage: env-check-kit validate <file> [--schema schema.json]");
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
    if (positional.length !== 1) fail("usage: env-check-kit secrets <file>");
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
    if (positional.length !== 1) fail("usage: env-check-kit redact <file>");
    const keep = flags.keep ? String(flags.keep).split(",").filter(Boolean) : [];
    process.stdout.write(redactEnv(readInput(positional[0]), { keep }));
    process.exit(0);
    break;
  }

  case "parse": {
    if (positional.length !== 1) fail("usage: env-check-kit parse <file>");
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

  default:
    console.error(`error: unknown command "${command}"\n`);
    console.log(HELP);
    process.exit(2);
}
