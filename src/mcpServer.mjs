import fs from 'node:fs';
import path from 'node:path';
import {
  MAX_SAFE_BI,
  INT64_MAX_BI,
  UINT64_MAX_BI,
  diffLosslessJson,
  inspectJsonPayload,
} from './engine.mjs';

export const SERVER_VERSION = '1.0.0';

export const SERVER_INSTRUCTIONS =
  'Use jsonsafe-mcp to parse JSON and multi-line .jsonl streams losslessly without JSON.parse() IEEE-754 float64 rounding (> 2^53 - 1), decode 64-bit Twitter/Discord/Epoch Snowflake timestamps, recursively un-escape nested stringified JSON logs, compute lossless RFC 6902 JSON Patches catching 1-ULP int64 mutations, and infer TypeScript, Zod v3, Go struct, PostgreSQL DDL, and JSON Schema Draft 2020-12 definitions.';

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export const IEEE754_BOUNDARIES_CATALOG = {
  version: SERVER_VERSION,
  boundaries: {
    jsMaxSafeInteger: MAX_SAFE_BI.toString(),
    signedInt64Max: INT64_MAX_BI.toString(),
    unsignedUint64Max: UINT64_MAX_BI.toString(),
  },
  classicFailureExample: {
    rawLiteral: '1861928374659182593',
    corruptedByJsonParse: String(Number('1861928374659182593')),
    lossInUlp: '7',
    impact: 'Corrupts Snowflake primary keys, Stripe/WeChat/Alipay ledger amounts, and trace IDs.',
  },
};

export const FIVE_TARGET_TYPE_MAPPING = {
  version: SERVER_VERSION,
  mappings: [
    {
      category: 'int64_unsafe (> 9007199254740991)',
      typescript: 'string | bigint',
      zod: 'z.union([z.string().regex(/^-?\\d+$/), z.bigint()])',
      go: 'int64',
      postgres: 'BIGINT',
      jsonSchema: '{"type":"integer","format":"int64","x-js-unsafe-int64":true}',
    },
    {
      category: 'uint64_unsafe (> 9223372036854775807)',
      typescript: 'string | bigint',
      zod: 'z.union([z.string().regex(/^-?\\d+$/), z.bigint()])',
      go: 'uint64',
      postgres: 'NUMERIC(20, 0)',
      jsonSchema: '{"type":"integer","format":"uint64","x-js-unsafe-int64":true}',
    },
    {
      category: 'decimal_unsafe (>15 significant digits)',
      typescript: 'string',
      zod: 'z.string().regex(/^-?\\d+(?:\\.\\d+)?(?:[eE][+-]?\\d+)?$/)',
      go: 'json.Number',
      postgres: 'NUMERIC(38, 18)',
      jsonSchema: '{"type":"number","format":"decimal","x-js-unsafe-decimal":true}',
    },
  ],
};

export const TOOLS = [
  {
    name: 'inspect_lossless_bigint_json',
    description:
      'Parses raw JSON or multi-line .jsonl payloads offline without IEEE-754 float64 truncation (> 2^53 - 1), flagging unsafe int64/decimal paths, decoding Snowflake timestamps, detecting duplicate keys, and previewing JWT claims.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        payloadContent: {
          type: 'string',
          description:
            'Raw JSON document or multi-line .jsonl / NDJSON text inspected losslessly in local memory without JSON.parse() rounding.',
        },
        filePath: {
          type: 'string',
          description:
            'Optional local file path to a .json or .jsonl file on disk when payloadContent is omitted.',
        },
        format: {
          type: 'string',
          enum: ['auto', 'json', 'jsonl'],
          description:
            'Input stream parsing mode: "auto" (default), single-document "json", or multi-line "jsonl".',
        },
        expandUnescaped: {
          type: 'boolean',
          description:
            'When true (default), recursively parses stringified JSON values inside logs so nested int64 hazards are surfaced.',
        },
        includeFormattedOutput: {
          type: 'boolean',
          description:
            'When true (default), returns both lossless formatted JSON/JSONL and safe-quoted JSON where unsafe numbers are wrapped as strings.',
        },
      },
    },
  },
  {
    name: 'infer_multi_target_schema',
    description:
      'Infers unified schemas across single JSON payloads or 1,000+ .jsonl rows (optional ?, | null, UUID, ISO timestamps, and string | bigint hazards) into TypeScript, Zod v3, Go struct, PostgreSQL DDL, and JSON Schema Draft 2020-12.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        payloadContent: {
          type: 'string',
          description:
            'Raw JSON object, JSON array, or multi-line .jsonl sample stream used for union schema and type inference.',
        },
        filePath: {
          type: 'string',
          description:
            'Optional local file path to a .json or .jsonl sample file on disk when payloadContent is omitted.',
        },
        rootName: {
          type: 'string',
          description:
            'Root PascalCase type or struct identifier emitted in TypeScript, Zod v3, Go, and JSON Schema (defaults to "RootRecord").',
        },
        tableName: {
          type: 'string',
          description:
            'Target snake_case SQL table identifier emitted in PostgreSQL CREATE TABLE DDL (defaults to "json_records").',
        },
        expandUnescaped: {
          type: 'boolean',
          description:
            'When true (default), promotes nested stringified JSON log strings into structured object types instead of opaque strings.',
        },
        targets: {
          type: 'array',
          items: {
            type: 'string',
            enum: ['typescript', 'zod', 'go', 'postgres', 'jsonSchema'],
          },
          description:
            'Optional subset of codegen targets to return; when omitted, all five targets (TypeScript, Zod, Go, PostgreSQL, JSON Schema) are returned.',
        },
      },
    },
  },
  {
    name: 'diff_lossless_rfc6902_patch',
    description:
      'Computes a lossless RFC 6902 JSON Patch (add, remove, replace) between two JSON snapshots, catching 1-ULP 64-bit Snowflake and high-precision decimal mutations that JSON.parse() silently misses.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        leftContent: {
          type: 'string',
          description:
            'Baseline ("before") raw JSON document compared with exact arbitrary-precision numeric fidelity.',
        },
        leftPath: {
          type: 'string',
          description:
            'Optional local file path to the baseline ("before") JSON snapshot when leftContent is omitted.',
        },
        rightContent: {
          type: 'string',
          description:
            'Target ("after") raw JSON document compared against the baseline snapshot for RFC 6902 patch generation.',
        },
        rightPath: {
          type: 'string',
          description:
            'Optional local file path to the target ("after") JSON snapshot when rightContent is omitted.',
        },
        expandUnescaped: {
          type: 'boolean',
          description:
            'When true, recursively un-escapes nested stringified JSON fields on both sides before computing deep structural RFC 6902 diffs.',
        },
      },
    },
  },
  {
    name: 'unescape_nested_json_logs',
    description:
      'Recursively un-escapes nested stringified JSON fields inside gateway, Kafka, or OpenTelemetry .json/.jsonl logs while preserving exact 64-bit Snowflake IDs and redacting JWT signatures.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        payloadContent: {
          type: 'string',
          description:
            'Raw JSON or multi-line .jsonl log text containing double- or triple-escaped JSON string fields.',
        },
        filePath: {
          type: 'string',
          description:
            'Optional local file path to a .json or .jsonl log file on disk when payloadContent is omitted.',
        },
        quoteUnsafeNumbers: {
          type: 'boolean',
          description:
            'When true, quotes unsafe int64/uint64/decimal literals as strings in the un-escaped output so downstream JSON.parse() callers stay lossless.',
        },
      },
    },
  },
];

export const PROMPTS = [
  {
    name: 'audit-json-int64-precision-hazards',
    description:
      'Inspect an API response or .jsonl log file for 64-bit Snowflake ID truncation (> 2^53 - 1), high-precision decimal loss, and nested escaped JSON.',
    arguments: [
      {
        name: 'filePath',
        description: 'Path to the .json or .jsonl file to audit.',
        required: true,
      },
    ],
  },
  {
    name: 'generate-jsonl-5target-schema',
    description:
      'Infer TypeScript, Zod v3, Go struct, PostgreSQL DDL, and JSON Schema Draft 2020-12 definitions from a .json or .jsonl payload.',
    arguments: [
      {
        name: 'filePath',
        description: 'Path to the sample .json or .jsonl file.',
        required: true,
      },
      {
        name: 'rootName',
        description: 'Root PascalCase model or struct name.',
        required: false,
      },
    ],
  },
];

export const RESOURCES = [
  {
    uri: 'jsonsafe://reference/ieee754-int64-boundaries',
    name: 'IEEE-754 Float64 vs Signed/Unsigned 64-Bit Integer Boundaries',
    description:
      'Exact numeric boundaries where standard JavaScript JSON.parse() silently rounds 64-bit Snowflake IDs and financial decimals.',
    mimeType: 'application/json',
  },
  {
    uri: 'jsonsafe://reference/5target-type-mapping',
    name: 'JsonSafe 5-Target Safe BigInt & Decimal Codegen Mapping',
    description:
      'Deterministic mapping from unsafe JSON numeric literals to TypeScript, Zod v3, Go, PostgreSQL, and JSON Schema Draft 2020-12.',
    mimeType: 'application/json',
  },
];

const RESOURCE_CONTENTS = {
  'jsonsafe://reference/ieee754-int64-boundaries': JSON.stringify(IEEE754_BOUNDARIES_CATALOG, null, 2),
  'jsonsafe://reference/5target-type-mapping': JSON.stringify(FIVE_TARGET_TYPE_MAPPING, null, 2),
};

function resolvePayloadInput(contentVal, pathVal, label = 'payload') {
  if (typeof contentVal === 'string' && contentVal.trim()) {
    return contentVal;
  }
  if (typeof pathVal === 'string' && pathVal.trim()) {
    const abs = path.resolve(pathVal.trim());
    if (!fs.existsSync(abs)) {
      throw new Error(`Input ${label} file not found at path: ${pathVal}`);
    }
    return fs.readFileSync(abs, 'utf8');
  }
  throw new Error(
    label === 'payload'
      ? 'Provide either "payloadContent" or "filePath".'
      : `Provide either "${label}Content" or "${label}Path".`
  );
}

export async function executeTool(toolName, args = {}) {
  if (toolName === 'inspect_lossless_bigint_json') {
    const raw = resolvePayloadInput(args.payloadContent, args.filePath, 'payload');
    const expandUnescaped = args.expandUnescaped !== false;
    const includeFormatted = args.includeFormattedOutput !== false;
    const inspected = inspectJsonPayload(raw, {
      format: args.format || 'auto',
      expandUnescaped,
    });
    const result = {
      ok: inspected.ok,
      format: inspected.format,
      rowCount: inspected.rowCount,
      hazardCount: inspected.hazards.length,
      duplicateKeyCount: inspected.duplicateKeys.length,
      unescapedFieldCount: inspected.unescapedStrings.length,
      jwtPreviewCount: inspected.jwtPreviews.length,
      hazards: inspected.hazards,
      snowflakes: inspected.snowflakes,
      duplicateKeys: inspected.duplicateKeys,
      jwtPreviews: inspected.jwtPreviews,
      lineErrors: inspected.lineErrors,
    };
    if (includeFormatted) {
      result.formattedLossless = inspected.formattedLossless;
      result.formattedSafeQuoted = inspected.formattedSafeQuoted;
    }
    return result;
  }

  if (toolName === 'infer_multi_target_schema') {
    const raw = resolvePayloadInput(args.payloadContent, args.filePath, 'payload');
    const expandUnescaped = args.expandUnescaped !== false;
    const inspected = inspectJsonPayload(raw, {
      expandUnescaped,
      rootName: args.rootName || 'RootRecord',
      tableName: args.tableName || 'json_records',
    });
    const allTargets = ['typescript', 'zod', 'go', 'postgres', 'jsonSchema'];
    const selected =
      Array.isArray(args.targets) && args.targets.length > 0
        ? allTargets.filter((t) => args.targets.includes(t))
        : allTargets;
    const codegen = {};
    for (const t of selected) {
      codegen[t] = inspected.schema[t];
    }
    return {
      format: inspected.format,
      sampleCount: inspected.schema.sampleCount,
      fieldCount: inspected.schema.fieldCount,
      unsafeHazardCount: inspected.hazards.length,
      hazards: inspected.hazards,
      codegen,
    };
  }

  if (toolName === 'diff_lossless_rfc6902_patch') {
    const leftRaw = resolvePayloadInput(args.leftContent, args.leftPath, 'left');
    const rightRaw = resolvePayloadInput(args.rightContent, args.rightPath, 'right');
    const diff = diffLosslessJson(leftRaw, rightRaw, {
      expandUnescaped: Boolean(args.expandUnescaped),
    });
    return {
      identical: diff.identical,
      counts: diff.counts,
      operations: diff.operations,
      patchJson: diff.patchJson,
      leftHazardCount: diff.leftHazards.length,
      rightHazardCount: diff.rightHazards.length,
    };
  }

  if (toolName === 'unescape_nested_json_logs') {
    const raw = resolvePayloadInput(args.payloadContent, args.filePath, 'payload');
    const inspected = inspectJsonPayload(raw, {
      expandUnescaped: true,
    });
    const quoteUnsafe = Boolean(args.quoteUnsafeNumbers);
    return {
      format: inspected.format,
      rowCount: inspected.rowCount,
      unescapedFieldCount: inspected.unescapedStrings.length,
      unescapedPaths: inspected.unescapedStrings,
      surfacedHazardCount: inspected.hazards.length,
      surfacedHazards: inspected.hazards,
      jwtPreviews: inspected.jwtPreviews,
      expandedOutput: quoteUnsafe ? inspected.formattedSafeQuoted : inspected.formattedLossless,
    };
  }

  throw new Error(`Unknown tool: ${toolName}`);
}

export function createJsonRpcHandler() {
  return async function handleMessage(msg) {
    if (!msg || typeof msg !== 'object' || !msg.method) return null;
    const { id, method, params } = msg;

    if (id === undefined || id === null) return null;

    try {
      if (method === 'initialize') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: params?.protocolVersion || '2024-11-05',
            capabilities: { tools: {}, prompts: {}, resources: {} },
            serverInfo: { name: 'jsonsafe-mcp', version: SERVER_VERSION },
            instructions: SERVER_INSTRUCTIONS,
          },
        };
      }
      if (method === 'ping' || method === 'logging/setLevel') {
        return { jsonrpc: '2.0', id, result: {} };
      }
      if (method === 'tools/list') {
        return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
      }
      if (method === 'prompts/list') {
        return { jsonrpc: '2.0', id, result: { prompts: PROMPTS } };
      }
      if (method === 'prompts/get') {
        const promptName = params?.name;
        const found = PROMPTS.find((p) => p.name === promptName);
        if (!found) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: `Unknown prompt: ${promptName}` },
          };
        }
        const filePath = params?.arguments?.filePath || './events.jsonl';
        const rootName = params?.arguments?.rootName || 'TraceEvent';
        const userText =
          promptName === 'audit-json-int64-precision-hazards'
            ? `Use inspect_lossless_bigint_json and unescape_nested_json_logs on "${filePath}" to detect any 64-bit Snowflake IDs (> 2^53 - 1), high-precision decimals, duplicate keys, or nested escaped JSON fields.`
            : `Use infer_multi_target_schema on "${filePath}" (rootName: "${rootName}") to generate lossless TypeScript, Zod v3, Go struct, PostgreSQL DDL, and JSON Schema Draft 2020-12 definitions.`;
        return {
          jsonrpc: '2.0',
          id,
          result: {
            description: found.description,
            messages: [{ role: 'user', content: { type: 'text', text: userText } }],
          },
        };
      }
      if (method === 'resources/list') {
        return { jsonrpc: '2.0', id, result: { resources: RESOURCES } };
      }
      if (method === 'resources/read') {
        const uri = params?.uri;
        const meta = RESOURCES.find((r) => r.uri === uri);
        if (!meta || !(uri in RESOURCE_CONTENTS)) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: `Unknown resource URI: ${uri}` },
          };
        }
        return {
          jsonrpc: '2.0',
          id,
          result: {
            contents: [{ uri: meta.uri, mimeType: meta.mimeType, text: RESOURCE_CONTENTS[uri] }],
          },
        };
      }
      if (method === 'resources/templates/list') {
        return { jsonrpc: '2.0', id, result: { resourceTemplates: [] } };
      }
      if (method === 'tools/call') {
        const toolName = params?.name;
        const toolArgs = params?.arguments || {};
        const output = await executeTool(toolName, toolArgs);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(output, null, 2) }],
          },
        };
      }
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32000, message: err?.message || String(err) },
      };
    }
  };
}

export function startStdioServer(stdin = process.stdin, stdout = process.stdout) {
  const handle = createJsonRpcHandler();
  let buffer = Buffer.alloc(0);
  let processing = false;

  async function processBuffer() {
    if (processing) return;
    processing = true;
    try {
      while (buffer.length > 0) {
        let trimIdx = 0;
        while (
          trimIdx < buffer.length &&
          (buffer[trimIdx] === 13 || buffer[trimIdx] === 10 || buffer[trimIdx] === 32 || buffer[trimIdx] === 9)
        ) {
          trimIdx += 1;
        }
        if (trimIdx > 0) {
          buffer = buffer.subarray(trimIdx);
          if (buffer.length === 0) return;
        }

        const headStr = buffer.subarray(0, Math.min(buffer.length, 64)).toString('utf8');
        if (/^Content-Length:/i.test(headStr)) {
          const sepIdx = buffer.indexOf('\r\n\r\n');
          if (sepIdx === -1) return;
          const headerText = buffer.subarray(0, sepIdx).toString('utf8');
          const m = headerText.match(/Content-Length:\s*(\d+)/i);
          if (!m) {
            buffer = Buffer.alloc(0);
            return;
          }
          const len = Number(m[1]);
          const bodyStart = sepIdx + 4;
          if (buffer.length < bodyStart + len) return;
          const bodyBuf = buffer.subarray(bodyStart, bodyStart + len);
          buffer = buffer.subarray(bodyStart + len);
          const msg = JSON.parse(bodyBuf.toString('utf8'));
          const reply = await handle(msg);
          if (reply) {
            const payload = Buffer.from(JSON.stringify(reply), 'utf8');
            stdout.write(`Content-Length: ${payload.length}\r\n\r\n`);
            stdout.write(payload);
          }
        } else {
          const nlIdx = buffer.indexOf('\n');
          if (nlIdx === -1) return;
          const line = buffer.subarray(0, nlIdx).toString('utf8').trim();
          buffer = buffer.subarray(nlIdx + 1);
          if (!line) continue;
          const msg = JSON.parse(line);
          const reply = await handle(msg);
          if (reply) stdout.write(`${JSON.stringify(reply)}\n`);
        }
      }
    } finally {
      processing = false;
    }
  }

  stdin.on('data', (chunk) => {
    const bufChunk = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    buffer = Buffer.concat([buffer, bufChunk]);
    void processBuffer();
  });
}
