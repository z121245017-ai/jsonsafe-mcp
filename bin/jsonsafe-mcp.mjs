#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { diffLosslessJson, inspectJsonPayload } from '../src/engine.mjs';
import { SERVER_VERSION, TOOLS, executeTool, startStdioServer } from '../src/mcpServer.mjs';

const args = process.argv.slice(2);

if (args.includes('--help') || args.includes('-h')) {
  console.log(
    [
      `jsonsafe-mcp v${SERVER_VERSION} — Offline Lossless BigInt JSON/JSONL, RFC 6902 Diff & 5-Target Schema MCP Server & CLI`,
      '',
      'Usage:',
      '  jsonsafe-mcp                                                         Start MCP stdio server (NDJSON + Content-Length)',
      '  jsonsafe-mcp --list                                                  List available MCP tool schemas',
      '  jsonsafe-mcp --cli <tool> [jsonArgs]                                 Invoke one MCP tool directly and print JSON',
      '  jsonsafe-mcp --input <file> [--target ts|zod|go|postgres|jsonschema] Inspect JSON/JSONL (--fail-on-unsafe exits 2)',
      '  jsonsafe-mcp --diff <leftFile> <rightFile> [--fail-on-diff]          Compute lossless RFC 6902 JSON Patch',
      '  jsonsafe-mcp --version                                               Print version',
      '',
    ].join('\n')
  );
  process.exit(0);
}

if (args.includes('--version') || args.includes('-v')) {
  console.log(SERVER_VERSION);
  process.exit(0);
}

if (args.includes('--list')) {
  console.log(JSON.stringify(TOOLS, null, 2));
  process.exit(0);
}

const cliIdx = args.indexOf('--cli');
if (cliIdx !== -1) {
  const toolName = args[cliIdx + 1];
  const rawJson = args[cliIdx + 2] || '{}';
  if (!toolName) {
    console.error('Missing tool name after --cli');
    process.exit(1);
  }
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    console.error(`Invalid JSON arguments: ${err.message}`);
    process.exit(1);
  }
  executeTool(toolName, parsed)
    .then((res) => {
      console.log(JSON.stringify(res, null, 2));
    })
    .catch((err) => {
      console.error(err?.message || String(err));
      process.exit(1);
    });
} else if (args.includes('--diff')) {
  const diffIdx = args.indexOf('--diff');
  const leftFile = args[diffIdx + 1];
  const rightFile = args[diffIdx + 2];
  const failOnDiff = args.includes('--fail-on-diff');
  const expandUnescaped = args.includes('--expand-unescaped');
  const jsonOut = args.includes('--json');

  if (!leftFile || !rightFile) {
    console.error('Usage: jsonsafe-mcp --diff <leftFile> <rightFile> [--fail-on-diff] [--json]');
    process.exit(1);
  }
  try {
    const leftRaw = fs.readFileSync(path.resolve(leftFile), 'utf8');
    const rightRaw = fs.readFileSync(path.resolve(rightFile), 'utf8');
    const diff = diffLosslessJson(leftRaw, rightRaw, { expandUnescaped });
    if (jsonOut) {
      console.log(JSON.stringify(diff, null, 2));
    } else {
      console.log(diff.patchJson);
    }
    process.exit(failOnDiff && !diff.identical ? 2 : 0);
  } catch (err) {
    console.error(err?.message || String(err));
    process.exit(1);
  }
} else if (args.includes('--input') || args.includes('-i')) {
  let inputFile = null;
  let target = '';
  let rootName = 'RootRecord';
  let tableName = 'json_records';
  let failOnUnsafe = false;
  let jsonOut = false;

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--input' || a === '-i') inputFile = args[++i] || null;
    else if (a === '--target' || a === '-t') target = (args[++i] || '').toLowerCase();
    else if (a === '--root-name') rootName = args[++i] || 'RootRecord';
    else if (a === '--table-name') tableName = args[++i] || 'json_records';
    else if (a === '--fail-on-unsafe') failOnUnsafe = true;
    else if (a === '--json') jsonOut = true;
  }

  if (!inputFile) {
    console.error('Missing --input <file>.');
    process.exit(1);
  }

  try {
    const absPath = path.resolve(inputFile);
    const raw = fs.readFileSync(absPath, 'utf8');
    const res = inspectJsonPayload(raw, { expandUnescaped: true, rootName, tableName });

    if (target) {
      const targetMap = {
        ts: res.schema.typescript,
        typescript: res.schema.typescript,
        zod: res.schema.zod,
        go: res.schema.go,
        postgres: res.schema.postgres,
        sql: res.schema.postgres,
        jsonschema: res.schema.jsonSchema,
      };
      if (!targetMap[target]) {
        console.error(`Unknown --target "${target}". Expected ts, zod, go, postgres, or jsonschema.`);
        process.exit(1);
      }
      console.log(targetMap[target]);
    } else if (jsonOut) {
      console.log(
        JSON.stringify(
          {
            ok: res.ok,
            format: res.format,
            rowCount: res.rowCount,
            hazardCount: res.hazards.length,
            duplicateKeyCount: res.duplicateKeys.length,
            unescapedCount: res.unescapedStrings.length,
            hazards: res.hazards,
          },
          null,
          2
        )
      );
    } else {
      console.log(
        `[JsonSafe] ${path.basename(absPath)} · Format: ${res.format.toUpperCase()} · Rows: ${res.rowCount} · Unsafe Hazards: ${res.hazards.length}`
      );
      for (const h of res.hazards) {
        console.log(`  [UNSAFE] ${h.path}: ${h.message}`);
      }
    }

    process.exit(failOnUnsafe && res.hazards.length > 0 ? 2 : 0);
  } catch (err) {
    console.error(err?.message || String(err));
    process.exit(1);
  }
} else {
  startStdioServer();
}
