import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { PROMPTS, RESOURCES, SERVER_INSTRUCTIONS, TOOLS, createJsonRpcHandler, executeTool } from '../src/mcpServer.mjs';
import { runGitHubAction } from '../bin/github-action.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, '..');
const cliBin = path.join(projectRoot, 'bin', 'jsonsafe-mcp.mjs');

const SAMPLE_GATEWAY_JSON = [
  '{',
  '  "order_id": 1861928374659182593,',
  '  "settlement_amount": 98123.456789012345678901,',
  '  "dup_field": 1,',
  '  "dup_field": 2,',
  '  "nested_log": "{\\"user_id\\":1861928374659182595,\\"role\\":\\"admin\\"}"',
  '}',
].join('\n');

const SAMPLE_JSONL_STREAM = [
  '{"event_id":1861928374659182593,"trace_id":"550e8400-e29b-41d4-a716-446655440001","deleted_at":null}',
  '{"event_id":1861928374659182594,"trace_id":"550e8400-e29b-41d4-a716-446655440002","deleted_at":"2026-11-28T12:00:00Z","coupon_code":"VIP2026"}',
].join('\n');

test('1. Tool schemas enforce >= 40-char descriptions, additionalProperties: false, and boolean safety annotations', () => {
  assert.equal(TOOLS.length, 4);
  assert.deepEqual(
    TOOLS.map((t) => t.name),
    [
      'inspect_lossless_bigint_json',
      'infer_multi_target_schema',
      'diff_lossless_rfc6902_patch',
      'unescape_nested_json_logs',
    ]
  );
  assert.ok(SERVER_INSTRUCTIONS.length >= 80);
  for (const tool of TOOLS) {
    assert.ok(tool.description.length >= 60, `${tool.name} description too short`);
    assert.equal(tool.inputSchema.type, 'object');
    assert.equal(tool.inputSchema.additionalProperties, false);
    for (const [propName, propSpec] of Object.entries(tool.inputSchema.properties)) {
      assert.ok(
        typeof propSpec.description === 'string' && propSpec.description.length >= 40,
        `${tool.name}.${propName} description < 40 chars`
      );
    }
    assert.equal(tool.annotations.readOnlyHint, true);
    assert.equal(tool.annotations.destructiveHint, false);
    assert.equal(tool.annotations.idempotentHint, true);
    assert.equal(tool.annotations.openWorldHint, false);
  }
});

test('2. inspect_lossless_bigint_json detects int64 Snowflake, high-precision decimal, nested unescaped int64, and duplicate keys', async () => {
  const res = await executeTool('inspect_lossless_bigint_json', {
    payloadContent: SAMPLE_GATEWAY_JSON,
  });
  assert.equal(res.ok, true);
  assert.equal(res.format, 'json');
  assert.equal(res.hazardCount, 3);
  assert.equal(res.duplicateKeyCount, 1);
  assert.equal(res.unescapedFieldCount, 1);
  assert.match(res.formattedLossless, /1861928374659182593/);
  assert.match(res.formattedSafeQuoted, /"1861928374659182593"/);
});

test('3. infer_multi_target_schema merges optional and nullable fields across JSONL rows into all 5 targets', async () => {
  const res = await executeTool('infer_multi_target_schema', {
    payloadContent: SAMPLE_JSONL_STREAM,
    rootName: 'AuditEvent',
    tableName: 'audit_events',
  });
  assert.equal(res.format, 'jsonl');
  assert.equal(res.sampleCount, 2);
  assert.equal(res.unsafeHazardCount, 2);
  assert.match(res.codegen.typescript, /export interface AuditEvent/);
  assert.match(res.codegen.typescript, /event_id: string \| bigint;/);
  assert.match(res.codegen.typescript, /deleted_at: string \| null;/);
  assert.match(res.codegen.typescript, /coupon_code\?: string;/);
  assert.match(res.codegen.zod, /z\.union\(\[z\.string\(\)/);
  assert.match(res.codegen.go, /type AuditEvent struct/);
  assert.match(res.codegen.postgres, /CREATE TABLE IF NOT EXISTS "audit_events"/);
  assert.match(res.codegen.jsonSchema, /"x-js-unsafe-int64": true/);
});

test('3b. infer_multi_target_schema supports target filtering (e.g. only zod and postgres)', async () => {
  const res = await executeTool('infer_multi_target_schema', {
    payloadContent: SAMPLE_JSONL_STREAM,
    targets: ['zod', 'postgres'],
  });
  assert.deepEqual(Object.keys(res.codegen), ['zod', 'postgres']);
});

test('3c. inspect_lossless_bigint_json decodes JWT claims and redacts signature offline', async () => {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ sub: 'u_99', exp: 1893456000 })).toString('base64url');
  const token = `${header}.${payload}.sig_secret_demo`;
  const res = await executeTool('inspect_lossless_bigint_json', {
    payloadContent: JSON.stringify({ auth: `Bearer ${token}` }),
  });
  assert.equal(res.jwtPreviewCount, 1);
  assert.equal(res.jwtPreviews[0].signatureRedacted, true);
});

test('4. diff_lossless_rfc6902_patch catches 1-ULP int64 Snowflake mutation missed by JSON.parse()', async () => {
  const snapA = '{"order_id":1861928374659182593,"state":"pending"}';
  const snapB = '{"order_id":1861928374659182594,"state":"pending"}';
  assert.equal(JSON.parse(snapA).order_id, JSON.parse(snapB).order_id);

  const res = await executeTool('diff_lossless_rfc6902_patch', {
    leftContent: snapA,
    rightContent: snapB,
  });
  assert.equal(res.identical, false);
  assert.equal(res.counts.missedByJsonParse, 1);
  assert.equal(res.operations[0].op, 'replace');
  assert.equal(res.operations[0].path, '/order_id');
  assert.match(res.patchJson, /1861928374659182594/);
});

test('5. unescape_nested_json_logs expands nested JSON strings and optionally quotes unsafe int64s', async () => {
  const res = await executeTool('unescape_nested_json_logs', {
    payloadContent: SAMPLE_GATEWAY_JSON,
    quoteUnsafeNumbers: true,
  });
  assert.equal(res.unescapedFieldCount, 1);
  assert.equal(res.surfacedHazardCount, 3);
  assert.match(res.expandedOutput, /"user_id": "1861928374659182595"/);
});

test('6. JSON-RPC handler supports initialize, tools/list, tools/call, prompts/list, prompts/get, resources/list, and resources/read', async () => {
  const handle = createJsonRpcHandler();

  const init = await handle({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  assert.equal(init.result.serverInfo.name, 'jsonsafe-mcp');
  assert.ok(init.result.instructions.length >= 60);

  const tList = await handle({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  assert.equal(tList.result.tools.length, 4);

  const pList = await handle({ jsonrpc: '2.0', id: 3, method: 'prompts/list', params: {} });
  assert.equal(pList.result.prompts.length, PROMPTS.length);

  const pGet = await handle({
    jsonrpc: '2.0',
    id: 4,
    method: 'prompts/get',
    params: { name: 'audit-json-int64-precision-hazards', arguments: { filePath: './trace.jsonl' } },
  });
  assert.match(pGet.result.messages[0].content.text, /trace\.jsonl/);

  const rList = await handle({ jsonrpc: '2.0', id: 5, method: 'resources/list', params: {} });
  assert.equal(rList.result.resources.length, RESOURCES.length);

  const rRead = await handle({
    jsonrpc: '2.0',
    id: 6,
    method: 'resources/read',
    params: { uri: 'jsonsafe://reference/ieee754-int64-boundaries' },
  });
  assert.match(rRead.result.contents[0].text, /9007199254740991/);

  const tCall = await handle({
    jsonrpc: '2.0',
    id: 7,
    method: 'tools/call',
    params: {
      name: 'diff_lossless_rfc6902_patch',
      arguments: { leftContent: '{"x":1861928374659182593}', rightContent: '{"x":1861928374659182594}' },
    },
  });
  const parsed = JSON.parse(tCall.result.content[0].text);
  assert.equal(parsed.counts.missedByJsonParse, 1);
});

test('7. Live child-process stdio server handles both NDJSON and Content-Length JSON-RPC framing', async () => {
  const runFraming = (useContentLength) =>
    new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [cliBin], { stdio: ['pipe', 'pipe', 'pipe'] });
      let out = Buffer.alloc(0);
      child.stdout.on('data', (chunk) => {
        out = Buffer.concat([out, chunk]);
        const str = out.toString('utf8');
        if (str.includes('"jsonsafe-mcp"')) {
          child.kill('SIGTERM');
          resolve(str);
        }
      });
      child.on('error', reject);
      const req = JSON.stringify({ jsonrpc: '2.0', id: 88, method: 'initialize', params: {} });
      if (useContentLength) {
        const buf = Buffer.from(req, 'utf8');
        child.stdin.write(`Content-Length: ${buf.length}\r\n\r\n`);
        child.stdin.write(buf);
      } else {
        child.stdin.write(`${req}\n`);
      }
    });

  const ndjsonReply = await runFraming(false);
  assert.match(ndjsonReply, /"id":88/);

  const clReply = await runFraming(true);
  assert.match(clReply, /^Content-Length:/);
  assert.match(clReply, /"id":88/);
});

test('8. CLI supports --list, --cli, --diff, and --input --fail-on-unsafe exit codes (0 clean vs 2 unsafe)', () => {
  const listed = JSON.parse(execFileSync(process.execPath, [cliBin, '--list'], { encoding: 'utf8' }));
  assert.equal(listed.length, 4);

  const cliRes = JSON.parse(
    execFileSync(
      process.execPath,
      [cliBin, '--cli', 'inspect_lossless_bigint_json', '{"payloadContent":"{\\"safe\\":42}"}'],
      { encoding: 'utf8' }
    )
  );
  assert.equal(cliRes.hazardCount, 0);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'jsonsafe-mcp-cli-'));
  try {
    const cleanFile = path.join(tmpDir, 'clean.json');
    fs.writeFileSync(cleanFile, '{"id":42,"name":"ok"}\n', 'utf8');
    const cleanOut = JSON.parse(
      execFileSync(process.execPath, [cliBin, '--input', cleanFile, '--fail-on-unsafe', '--json'], { encoding: 'utf8' })
    );
    assert.equal(cleanOut.hazardCount, 0);

    const unsafeFile = path.join(tmpDir, 'unsafe.jsonl');
    fs.writeFileSync(unsafeFile, `${SAMPLE_JSONL_STREAM}\n`, 'utf8');
    let code = 0;
    try {
      execFileSync(process.execPath, [cliBin, '--input', unsafeFile, '--fail-on-unsafe'], { stdio: 'pipe' });
    } catch (err) {
      code = err.status;
    }
    assert.equal(code, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('9. GitHub Action discovers JSON/JSONL files, emits ::error annotations, writes GITHUB_OUTPUT & TypeScript schema', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'jsonsafe-action-'));
  try {
    const fixturePath = path.join(tmpDir, 'trace.jsonl');
    const outFile = path.join(tmpDir, 'github_output.txt');
    const summaryFile = path.join(tmpDir, 'step_summary.md');
    fs.writeFileSync(fixturePath, `${SAMPLE_JSONL_STREAM}\n`, 'utf8');

    let capturedStdout = '';
    const res = runGitHubAction({
      argv: ['--workspace', tmpDir, '--schema-target', 'ts', '--schema-output', 'generated/trace.ts'],
      env: { GITHUB_OUTPUT: outFile, GITHUB_STEP_SUMMARY: summaryFile },
      stdout: {
        write(s) {
          capturedStdout += s;
        },
      },
      stderr: { write() {} },
    });

    assert.equal(res.exitCode, 1);
    assert.equal(res.report.passed, false);
    assert.equal(res.report.unsafeHazards, 2);
    assert.match(capturedStdout, /::error file=trace\.jsonl/);
    assert.equal(fs.existsSync(path.join(tmpDir, 'generated', 'trace.ts')), true);
    assert.match(fs.readFileSync(outFile, 'utf8'), /passed=false/);
    assert.match(fs.readFileSync(summaryFile, 'utf8'), /JsonSafe Lossless BigInt & Precision CI Gate \(BLOCKED\)/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
