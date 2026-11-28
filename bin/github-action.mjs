#!/usr/bin/env node
/**
 * jsonsafe-mcp — GitHub Action & Pull-Request CI Gate (`node20`)
 * Audits repository `.json`, `.jsonl`, and `.ndjson` fixtures/logs for IEEE-754 int64/decimal
 * truncation hazards (> 2^53 - 1), duplicate object keys, and optional 5-target schema generation.
 */
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { inspectJsonPayload } from '../src/engine.mjs';

const JSON_EXTENSIONS = new Set(['.json', '.jsonl', '.ndjson']);

function parseBool(val, defaultVal = false) {
  if (val === undefined || val === null || String(val).trim() === '') return defaultVal;
  const s = String(val).trim().toLowerCase();
  if (s === 'true' || s === '1' || s === 'yes') return true;
  if (s === 'false' || s === '0' || s === 'no') return false;
  return defaultVal;
}

function escapeCommandData(str) {
  return String(str ?? '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function escapeCommandProp(str) {
  return escapeCommandData(str).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export function formatGitHubError({ file, line = 1, col = 1, title, message }) {
  const props = [`file=${escapeCommandProp(file)}`, `line=${Math.max(1, Number(line) || 1)}`];
  if (col && Number(col) > 0) props.push(`col=${Number(col)}`);
  if (title) props.push(`title=${escapeCommandProp(title)}`);
  return `::error ${props.join(',')}::${escapeCommandData(message)}`;
}

function readActionInput(env, hyphenName, fallback = '') {
  const upperHyphen = `INPUT_${hyphenName.toUpperCase()}`;
  const upperUnderscore = `INPUT_${hyphenName.toUpperCase().replace(/-/g, '_')}`;
  if (env[upperHyphen] !== undefined && env[upperHyphen] !== '') return env[upperHyphen];
  if (env[upperUnderscore] !== undefined && env[upperUnderscore] !== '') return env[upperUnderscore];
  return fallback;
}

function discoverJsonFiles(targetPaths, workspaceDir, ignoreSet) {
  const discovered = [];
  const seenAbs = new Set();

  function walk(absItem, explicitFile) {
    if (!fs.existsSync(absItem)) return;
    const st = fs.statSync(absItem);
    if (st.isDirectory()) {
      const base = path.basename(absItem);
      if (!explicitFile && ignoreSet.has(base)) return;
      for (const entry of fs.readdirSync(absItem, { withFileTypes: true })) {
        if (ignoreSet.has(entry.name)) continue;
        walk(path.join(absItem, entry.name), false);
      }
      return;
    }
    if (!st.isFile() || seenAbs.has(absItem)) return;
    const baseName = path.basename(absItem);
    if (!explicitFile && ignoreSet.has(baseName)) return;
    const ext = path.extname(baseName).toLowerCase();
    if (!JSON_EXTENSIONS.has(ext) && !explicitFile) return;
    seenAbs.add(absItem);
    discovered.push(absItem);
  }

  for (const rawTarget of targetPaths) {
    walk(path.resolve(workspaceDir, rawTarget), true);
  }

  return discovered.sort((a, b) => a.localeCompare(b));
}

function writeGitHubOutput(outputFile, kvMap) {
  if (!outputFile) return;
  const lines = [];
  for (const [k, v] of Object.entries(kvMap)) {
    const str = String(v ?? '');
    if (str.includes('\n')) {
      const delim = 'EOF_JSONSAFE_MCP';
      lines.push(`${k}<<${delim}`, str, delim);
    } else {
      lines.push(`${k}=${str}`);
    }
  }
  fs.appendFileSync(outputFile, `${lines.join('\n')}\n`, 'utf8');
}

function writeStepSummary(summaryFile, report) {
  if (!summaryFile) return;
  const md = [
    `## JsonSafe Lossless BigInt & Precision CI Gate (${report.passed ? 'PASSED' : 'BLOCKED'})`,
    '',
    '| Metric | Value |',
    '| :--- | ---: |',
    `| Audited JSON/JSONL Files | ${report.scannedFiles} |`,
    `| Total Inspected Rows | ${report.totalRows} |`,
    `| Unsafe IEEE-754 Numeric Hazards | ${report.unsafeHazards} |`,
    `| Duplicate Object Keys | ${report.duplicateKeys} |`,
    '',
  ];

  if (report.findings.length > 0) {
    md.push('### Precision & Key Findings', '');
    md.push('| File | Line | JSONPath | Kind | Raw Literal | Detail |');
    md.push('| :--- | ---: | :--- | :--- | :--- | :--- |');
    for (const f of report.findings) {
      md.push(
        `| \`${f.file}\` | ${f.line} | \`${f.path}\` | **${f.kind}** | \`${f.raw}\` | ${f.message} |`
      );
    }
    md.push('');
  }

  fs.appendFileSync(summaryFile, `${md.join('\n')}\n`, 'utf8');
}

export function runGitHubAction({
  argv = process.argv.slice(2),
  env = process.env,
  stdout = process.stdout,
  stderr = process.stderr,
} = {}) {
  let workspaceDir = env.GITHUB_WORKSPACE ? path.resolve(env.GITHUB_WORKSPACE) : process.cwd();
  let rawPaths = readActionInput(env, 'paths', '.');
  let expandUnescaped = parseBool(readActionInput(env, 'expand-unescaped', 'true'), true);
  let failOnUnsafe = parseBool(readActionInput(env, 'fail-on-unsafe', 'true'), true);
  let failOnDuplicateKeys = parseBool(readActionInput(env, 'fail-on-duplicate-keys', 'false'), false);
  let schemaTarget = readActionInput(env, 'schema-target', '').trim().toLowerCase();
  let schemaOutput = readActionInput(env, 'schema-output', '').trim();
  let rootName = readActionInput(env, 'root-name', 'PayloadRecord').trim() || 'PayloadRecord';
  let rawIgnore = readActionInput(
    env,
    'ignore',
    'node_modules,.git,dist,build,coverage,vendor,test,tests,package.json,package-lock.json,tsconfig.json,glama.json'
  );
  let jsonOnly = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--workspace') workspaceDir = path.resolve(argv[++i]);
    else if (arg === '--paths') rawPaths = argv[++i] || '.';
    else if (arg === '--no-expand-unescaped') expandUnescaped = false;
    else if (arg === '--no-fail-on-unsafe') failOnUnsafe = false;
    else if (arg === '--fail-on-duplicate-keys') failOnDuplicateKeys = true;
    else if (arg === '--schema-target') schemaTarget = String(argv[++i] || '').trim().toLowerCase();
    else if (arg === '--schema-output') schemaOutput = String(argv[++i] || '').trim();
    else if (arg === '--root-name') rootName = String(argv[++i] || 'PayloadRecord').trim();
    else if (arg === '--ignore') rawIgnore = argv[++i] || '';
    else if (arg === '--json') jsonOnly = true;
  }

  const ignoreSet = new Set(
    rawIgnore
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  );
  const targetList = rawPaths
    .split(/[\n,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  const files = discoverJsonFiles(targetList.length > 0 ? targetList : ['.'], workspaceDir, ignoreSet);

  let scannedFiles = 0;
  let totalRows = 0;
  let unsafeHazards = 0;
  let duplicateKeys = 0;
  let blockingIssues = 0;
  let resolvedSchemaPath = '';
  const findings = [];
  const fileSummaries = [];

  for (const absFile of files) {
    const rawText = fs.readFileSync(absFile, 'utf8');
    const relFile = path.relative(workspaceDir, absFile).replace(/\\/g, '/') || path.basename(absFile);
    let inspected;
    try {
      inspected = inspectJsonPayload(rawText, {
        expandUnescaped,
        rootName,
      });
    } catch (err) {
      scannedFiles += 1;
      blockingIssues += 1;
      const errMsg = `Malformed JSON/JSONL: ${err.message}`;
      findings.push({
        file: relFile,
        line: err.line || 1,
        path: '$',
        kind: 'SYNTAX_ERROR',
        raw: '-',
        message: errMsg,
      });
      if (!jsonOnly) {
        stdout.write(
          `${formatGitHubError({ file: relFile, line: err.line || 1, title: 'JSON Syntax Error', message: errMsg })}\n`
        );
      }
      continue;
    }

    scannedFiles += 1;
    totalRows += inspected.rowCount;
    unsafeHazards += inspected.hazards.length;
    duplicateKeys += inspected.duplicateKeys.length;

    if (schemaOutput && schemaTarget && !resolvedSchemaPath) {
      const targetMap = {
        ts: inspected.schema.typescript,
        typescript: inspected.schema.typescript,
        zod: inspected.schema.zod,
        go: inspected.schema.go,
        postgres: inspected.schema.postgres,
        sql: inspected.schema.postgres,
        jsonschema: inspected.schema.jsonSchema,
      };
      if (targetMap[schemaTarget]) {
        const outAbs = path.resolve(workspaceDir, schemaOutput);
        fs.mkdirSync(path.dirname(outAbs), { recursive: true });
        fs.writeFileSync(outAbs, `${targetMap[schemaTarget]}\n`, 'utf8');
        resolvedSchemaPath = path.relative(workspaceDir, outAbs).replace(/\\/g, '/') || schemaOutput;
      }
    }

    for (const h of inspected.hazards) {
      findings.push({
        file: relFile,
        line: h.line || 1,
        path: h.path,
        kind: h.kind,
        raw: h.raw,
        message: h.message,
      });
      if (failOnUnsafe) {
        blockingIssues += 1;
        if (!jsonOnly) {
          stdout.write(
            `${formatGitHubError({
              file: relFile,
              line: h.line || 1,
              col: h.column || 1,
              title: `Unsafe ${h.kind} (${h.path})`,
              message: h.message,
            })}\n`
          );
        }
      }
    }

    for (const d of inspected.duplicateKeys) {
      const dupMsg = `Duplicate object key "${d.key}" at ${d.path} (overwrites earlier value in JSON.parse).`;
      findings.push({
        file: relFile,
        line: d.line || 1,
        path: d.path,
        kind: 'DUPLICATE_KEY',
        raw: d.key,
        message: dupMsg,
      });
      if (failOnDuplicateKeys) {
        blockingIssues += 1;
        if (!jsonOnly) {
          stdout.write(
            `${formatGitHubError({
              file: relFile,
              line: d.line || 1,
              col: d.column || 1,
              title: `Duplicate Key (${d.path})`,
              message: dupMsg,
            })}\n`
          );
        }
      }
    }

    fileSummaries.push({
      file: relFile,
      format: inspected.format,
      rows: inspected.rowCount,
      hazards: inspected.hazards.length,
      duplicateKeys: inspected.duplicateKeys.length,
    });
  }

  const passed = blockingIssues === 0;
  const report = {
    passed,
    scannedFiles,
    totalRows,
    unsafeHazards,
    duplicateKeys,
    blockingIssues,
    schemaPath: resolvedSchemaPath,
    files: fileSummaries,
    findings,
  };

  writeGitHubOutput(env.GITHUB_OUTPUT, {
    'scanned-files': scannedFiles,
    'total-rows': totalRows,
    'unsafe-hazards': unsafeHazards,
    'duplicate-keys': duplicateKeys,
    passed: String(passed),
    'schema-path': resolvedSchemaPath,
    'report-json': JSON.stringify(report),
  });

  writeStepSummary(env.GITHUB_STEP_SUMMARY, report);

  if (jsonOnly) {
    stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    stdout.write(
      `[JsonSafe Action] Scanned ${scannedFiles} file(s), ${totalRows} row(s) · Unsafe Hazards: ${unsafeHazards} · Verdict: ${
        passed ? 'PASSED' : 'BLOCKED'
      }\n`
    );
  }

  return {
    exitCode: passed ? 0 : 1,
    report,
  };
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isDirectRun) {
  const { exitCode } = runGitHubAction();
  process.exit(exitCode);
}
