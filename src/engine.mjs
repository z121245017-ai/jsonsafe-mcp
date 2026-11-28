/**
 * JsonSafe Lossless BigInt JSON/JSONL Lexer, Un-escaper, RFC 6902 Diff & 5-Target Schema Engine
 * Zero external dependencies. Runs identically in Node.js >= 20 and browser MV3 / offline HTML.
 */

export const MAX_SAFE_BI = 9007199254740991n;
export const INT32_MIN_BI = -2147483648n;
export const INT32_MAX_BI = 2147483647n;
export const INT64_MIN_BI = -9223372036854775808n;
export const INT64_MAX_BI = 9223372036854775807n;
export const UINT64_MAX_BI = 18446744073709551615n;

export const TWITTER_EPOCH_MS = 1288834974657n;
export const DISCORD_EPOCH_MS = 1420070400000n;
const MIN_PLAUSIBLE_MS = 1262304000000; // 2010-01-01T00:00:00Z
const MAX_PLAUSIBLE_MS = 2208988800000; // 2040-01-01T00:00:00Z

const IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const INTEGER_RE = /^-?(?:0|[1-9]\d*)$/;
const NUMBER_GRAMMAR_RE = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ISO_DATETIME_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})$/;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const JWT_TOKEN_RE = /^(?:Bearer\s+)?(eyJ[A-Za-z0-9_-]{4,})\.(eyJ[A-Za-z0-9_-]{4,})\.([A-Za-z0-9_-]*)$/;

export function formatJsonPath(basePath, keyOrIndex) {
  if (typeof keyOrIndex === 'number') {
    return `${basePath}[${keyOrIndex}]`;
  }
  if (IDENT_RE.test(keyOrIndex)) {
    return `${basePath}.${keyOrIndex}`;
  }
  return `${basePath}[${JSON.stringify(keyOrIndex)}]`;
}

export function escapeJsonPointerToken(segment) {
  return String(segment).replace(/~/g, '~0').replace(/\//g, '~1');
}

export function joinJsonPointer(basePointer, segment) {
  return `${basePointer}/${escapeJsonPointerToken(segment)}`;
}

/**
 * Normalizes any valid JSON number string into an exact canonical decimal key
 * (`[-]digits` + `e` + `scale`) without IEEE-754 float64 rounding.
 */
export function canonicalDecimalKey(numStr) {
  const s = String(numStr).trim();
  if (!NUMBER_GRAMMAR_RE.test(s)) return `RAW:${s}`;
  let idx = 0;
  let neg = false;
  if (s[idx] === '-') {
    neg = true;
    idx += 1;
  }
  const rest = s.slice(idx);
  const [mantissaPart, expPart] = rest.split(/[eE]/);
  const expOffset = expPart ? parseInt(expPart, 10) : 0;
  const dotIdx = mantissaPart.indexOf('.');
  let digits = '';
  let fracLen = 0;
  if (dotIdx === -1) {
    digits = mantissaPart;
  } else {
    digits = mantissaPart.slice(0, dotIdx) + mantissaPart.slice(dotIdx + 1);
    fracLen = mantissaPart.length - dotIdx - 1;
  }
  digits = digits.replace(/^0+/, '');
  if (digits.length === 0) return '0';
  const trailingZerosMatch = digits.match(/0+$/);
  let scale = expOffset - fracLen;
  if (trailingZerosMatch) {
    const tz = trailingZerosMatch[0].length;
    digits = digits.slice(0, digits.length - tz);
    scale += tz;
  }
  return `${neg ? '-' : ''}${digits}e${scale}`;
}

export function decodeBase64UrlUtf8(segment) {
  const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + '='.repeat(padLen);
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(padded, 'base64').toString('utf8');
  }
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

export function decodeSnowflakeOrEpoch(raw) {
  if (!INTEGER_RE.test(raw) || raw.startsWith('-')) return null;
  let bi;
  try {
    bi = BigInt(raw);
  } catch {
    return null;
  }

  // 64-bit Snowflake heuristic: shifted timestamp >= ~100,000,000,000 ms (~3.17 years post-epoch)
  if (bi >= 419430400000000000n && bi <= UINT64_MAX_BI) {
    const shifted = bi >> 22n;
    const twitterMs = Number(shifted + TWITTER_EPOCH_MS);
    const discordMs = Number(shifted + DISCORD_EPOCH_MS);
    const datacenterId = Number((bi >> 17n) & 0x1fn);
    const workerId = Number((bi >> 12n) & 0x1fn);
    const sequence = Number(bi & 0xfffn);

    const twitterPlausible = twitterMs >= MIN_PLAUSIBLE_MS && twitterMs <= MAX_PLAUSIBLE_MS;
    const discordPlausible = discordMs >= MIN_PLAUSIBLE_MS && discordMs <= MAX_PLAUSIBLE_MS;

    if (twitterPlausible || discordPlausible) {
      return {
        kind: 'snowflake',
        raw,
        twitterEpochMs: twitterPlausible ? twitterMs : null,
        twitterIso: twitterPlausible ? new Date(twitterMs).toISOString() : null,
        discordEpochMs: discordPlausible ? discordMs : null,
        discordIso: discordPlausible ? new Date(discordMs).toISOString() : null,
        datacenterId,
        workerId,
        sequence,
      };
    }
  }

  // 13-digit Unix Epoch Milliseconds
  if (raw.length === 13) {
    const ms = Number(bi);
    if (ms >= MIN_PLAUSIBLE_MS && ms <= MAX_PLAUSIBLE_MS) {
      return {
        kind: 'epoch_ms',
        raw,
        epochMs: ms,
        iso: new Date(ms).toISOString(),
      };
    }
  }

  // 10-digit Unix Epoch Seconds
  if (raw.length === 10) {
    const sec = Number(bi);
    const ms = sec * 1000;
    if (ms >= MIN_PLAUSIBLE_MS && ms <= MAX_PLAUSIBLE_MS) {
      return {
        kind: 'epoch_sec',
        raw,
        epochSec: sec,
        iso: new Date(ms).toISOString(),
      };
    }
  }

  return null;
}

export function classifyNumberLiteral(raw, path) {
  const jsNum = Number(raw);
  const jsRoundedString = Number.isFinite(jsNum) ? String(jsNum) : 'Infinity';

  if (INTEGER_RE.test(raw)) {
    const bi = BigInt(raw);
    const absBi = bi < 0n ? -bi : bi;
    const snowflake = decodeSnowflakeOrEpoch(raw);

    if (absBi > MAX_SAFE_BI) {
      let numericKind = 'bigint_unsafe';
      if (bi >= INT64_MIN_BI && bi <= INT64_MAX_BI) {
        numericKind = 'int64_unsafe';
      } else if (bi >= 0n && bi <= UINT64_MAX_BI) {
        numericKind = 'uint64_unsafe';
      }
      const hazardMessage =
        jsRoundedString !== raw
          ? `${path}: ${raw} would corrupt to ${jsRoundedString} in JS!`
          : `${path}: ${raw} exceeds Number.MAX_SAFE_INTEGER (2^53 - 1) and loses +1 integer precision in JS!`;

      return {
        numericKind,
        isInteger: true,
        isUnsafe: true,
        jsRoundedString,
        hazardMessage,
        snowflake,
      };
    }

    const numericKind = bi >= INT32_MIN_BI && bi <= INT32_MAX_BI ? 'int32' : 'int53';
    return {
      numericKind,
      isInteger: true,
      isUnsafe: false,
      jsRoundedString,
      hazardMessage: null,
      snowflake,
    };
  }

  // Non-integer float / decimal
  const canonicalRaw = canonicalDecimalKey(raw);
  const canonicalJs = Number.isFinite(jsNum) ? canonicalDecimalKey(jsRoundedString) : 'INF';
  const sigDigits = raw
    .replace(/^-/, '')
    .split(/[eE]/)[0]
    .replace('.', '')
    .replace(/^0+/, '').length;

  const losesDecimalPrecision = !Number.isFinite(jsNum) || canonicalRaw !== canonicalJs || sigDigits > 15;
  if (losesDecimalPrecision) {
    return {
      numericKind: 'decimal_unsafe',
      isInteger: false,
      isUnsafe: true,
      jsRoundedString,
      hazardMessage: `${path}: ${raw} would round to ${jsRoundedString} in IEEE-754 float64!`,
      snowflake: null,
    };
  }

  return {
    numericKind: 'float64',
    isInteger: false,
    isUnsafe: false,
    jsRoundedString,
    hazardMessage: null,
    snowflake: null,
  };
}

/**
 * Hand-written RFC 8259 recursive-descent lossless JSON parser.
 */
export function parseLosslessAst(source, options = {}) {
  const text = typeof source === 'string' && source.charCodeAt(0) === 0xfeff ? source.slice(1) : String(source);
  const len = text.length;
  const maxUnescapeDepth = options.maxUnescapeDepth ?? 4;
  const unescapeStrings = options.unescapeStrings !== false;
  const detectJwt = options.detectJwt !== false;
  const currentDepth = options.currentDepth ?? 0;
  const rootPath = options.basePath || '$';

  let pos = 0;
  let line = 1;
  let col = 1;

  const hazards = [];
  const snowflakes = [];
  const unescapedStrings = [];
  const jwtPreviews = [];
  const duplicateKeys = [];

  function fail(msg) {
    const err = new SyntaxError(`${msg} (line ${line}, column ${col})`);
    err.line = line;
    err.column = col;
    err.offset = pos;
    throw err;
  }

  function advance(n = 1) {
    for (let i = 0; i < n; i += 1) {
      if (text.charCodeAt(pos) === 10) {
        line += 1;
        col = 1;
      } else {
        col += 1;
      }
      pos += 1;
    }
  }

  function skipWhitespace() {
    while (pos < len) {
      const ch = text.charCodeAt(pos);
      if (ch === 32 || ch === 9 || ch === 13 || ch === 10) {
        advance(1);
      } else {
        break;
      }
    }
  }

  function readHex4() {
    if (pos + 4 > len) fail('Incomplete Unicode escape sequence');
    const hex = text.slice(pos, pos + 4);
    if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail(`Invalid Unicode escape \\u${hex}`);
    advance(4);
    return parseInt(hex, 16);
  }

  function parseStringToken() {
    const startOffset = pos;
    if (text.charCodeAt(pos) !== 34) fail('Expected string opening quote');
    advance(1);
    let out = '';
    while (pos < len) {
      const ch = text.charCodeAt(pos);
      if (ch === 34) {
        advance(1);
        return { value: out, raw: text.slice(startOffset, pos) };
      }
      if (ch < 0x20) {
        fail('Unescaped control character in JSON string');
      }
      if (ch === 92) {
        advance(1);
        if (pos >= len) fail('Unterminated escape sequence in string');
        const esc = text[pos];
        advance(1);
        switch (esc) {
          case '"':
            out += '"';
            break;
          case '\\':
            out += '\\';
            break;
          case '/':
            out += '/';
            break;
          case 'b':
            out += '\b';
            break;
          case 'f':
            out += '\f';
            break;
          case 'n':
            out += '\n';
            break;
          case 'r':
            out += '\r';
            break;
          case 't':
            out += '\t';
            break;
          case 'u': {
            const code = readHex4();
            if (code >= 0xd800 && code <= 0xdbff && pos + 2 <= len && text[pos] === '\\' && text[pos + 1] === 'u') {
              advance(2);
              const low = readHex4();
              if (low >= 0xdc00 && low <= 0xdfff) {
                const cp = ((code - 0xd800) << 10) + (low - 0xdc00) + 0x10000;
                out += String.fromCodePoint(cp);
              } else {
                out += String.fromCharCode(code, low);
              }
            } else {
              out += String.fromCharCode(code);
            }
            break;
          }
          default:
            fail(`Invalid escape character \\${esc}`);
        }
      } else {
        let chunkEnd = pos + 1;
        while (chunkEnd < len) {
          const c2 = text.charCodeAt(chunkEnd);
          if (c2 === 34 || c2 === 92 || c2 < 0x20) break;
          chunkEnd += 1;
        }
        out += text.slice(pos, chunkEnd);
        col += chunkEnd - pos;
        pos = chunkEnd;
      }
    }
    fail('Unterminated JSON string');
  }

  function parseNumberNode(path) {
    const start = pos;
    if (text[pos] === '-') advance(1);
    if (pos >= len) fail('Unexpected end of number');
    if (text[pos] === '0') {
      advance(1);
      if (pos < len && text[pos] >= '0' && text[pos] <= '9') {
        fail('Leading zeros are not permitted in JSON numbers');
      }
    } else if (text[pos] >= '1' && text[pos] <= '9') {
      while (pos < len && text[pos] >= '0' && text[pos] <= '9') advance(1);
    } else {
      fail(`Unexpected character '${text[pos]}' in number`);
    }

    if (pos < len && text[pos] === '.') {
      advance(1);
      if (pos >= len || text[pos] < '0' || text[pos] > '9') {
        fail('Expected digit after decimal point');
      }
      while (pos < len && text[pos] >= '0' && text[pos] <= '9') advance(1);
    }

    if (pos < len && (text[pos] === 'e' || text[pos] === 'E')) {
      advance(1);
      if (pos < len && (text[pos] === '+' || text[pos] === '-')) advance(1);
      if (pos >= len || text[pos] < '0' || text[pos] > '9') {
        fail('Expected digit in exponent');
      }
      while (pos < len && text[pos] >= '0' && text[pos] <= '9') advance(1);
    }

    const raw = text.slice(start, pos);
    const meta = classifyNumberLiteral(raw, path);
    if (meta.isUnsafe) {
      hazards.push({
        path,
        raw,
        jsCorrupted: meta.jsRoundedString,
        numericKind: meta.numericKind,
        message: meta.hazardMessage,
        snowflake: meta.snowflake,
        insideUnescapedString: currentDepth > 0,
      });
    }
    if (meta.snowflake) {
      snowflakes.push({
        path,
        ...meta.snowflake,
      });
    }

    return {
      type: 'number',
      raw,
      path,
      ...meta,
    };
  }

  function inspectStringExtras(strValue, rawToken, path) {
    const node = {
      type: 'string',
      value: strValue,
      raw: rawToken,
      path,
      unescapedAst: null,
      unescapeDepth: 0,
      jwtPreview: null,
    };

    const trimmed = strValue.trim();

    if (
      unescapeStrings &&
      currentDepth < maxUnescapeDepth &&
      trimmed.length >= 2 &&
      ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']')))
    ) {
      try {
        const sub = parseLosslessAst(trimmed, {
          maxUnescapeDepth,
          unescapeStrings: true,
          detectJwt,
          currentDepth: currentDepth + 1,
          basePath: path,
        });
        if (sub.ast && (sub.ast.type === 'object' || sub.ast.type === 'array')) {
          node.unescapedAst = sub.ast;
          node.unescapeDepth = currentDepth + 1;
          unescapedStrings.push({
            path,
            depth: currentDepth + 1,
            containerType: sub.ast.type,
            childCount: sub.ast.type === 'object' ? sub.ast.entries.length : sub.ast.items.length,
          });
          hazards.push(...sub.hazards);
          snowflakes.push(...sub.snowflakes);
          unescapedStrings.push(...sub.unescapedStrings);
          jwtPreviews.push(...sub.jwtPreviews);
          duplicateKeys.push(...sub.duplicateKeys);
        }
      } catch {
        // Leave ordinary strings intact
      }
    }

    if (detectJwt && trimmed.length >= 20 && trimmed.length <= 8192) {
      const m = JWT_TOKEN_RE.exec(trimmed);
      if (m) {
        try {
          const headerJson = decodeBase64UrlUtf8(m[1]);
          const payloadJson = decodeBase64UrlUtf8(m[2]);
          const headerParsed = parseLosslessAst(headerJson, {
            unescapeStrings: false,
            detectJwt: false,
            currentDepth: currentDepth + 1,
            basePath: `${path}<jwt.header>`,
          });
          const payloadParsed = parseLosslessAst(payloadJson, {
            unescapeStrings: false,
            detectJwt: false,
            currentDepth: currentDepth + 1,
            basePath: `${path}<jwt.payload>`,
          });
          if (headerParsed.ast.type === 'object' && payloadParsed.ast.type === 'object') {
            const headerObj = astToSafePreviewValue(headerParsed.ast);
            const payloadObj = astToSafePreviewValue(payloadParsed.ast);
            const expEntry = payloadParsed.ast.entries.find((e) => e.key === 'exp' && e.value.type === 'number');
            const iatEntry = payloadParsed.ast.entries.find((e) => e.key === 'iat' && e.value.type === 'number');
            const expSec = expEntry && INTEGER_RE.test(expEntry.value.raw) ? Number(expEntry.value.raw) : null;
            const iatSec = iatEntry && INTEGER_RE.test(iatEntry.value.raw) ? Number(iatEntry.value.raw) : null;

            const preview = {
              path,
              hasBearerPrefix: /^Bearer\s+/i.test(trimmed),
              header: headerObj,
              payload: payloadObj,
              expIso: expSec && Number.isFinite(expSec) ? new Date(expSec * 1000).toISOString() : null,
              iatIso: iatSec && Number.isFinite(iatSec) ? new Date(iatSec * 1000).toISOString() : null,
              unsafeClaims: payloadParsed.hazards,
              signatureRedacted: true,
            };
            node.jwtPreview = preview;
            jwtPreviews.push(preview);
            hazards.push(...payloadParsed.hazards);
            snowflakes.push(...payloadParsed.snowflakes);
          }
        } catch {
          // Not a valid UTF-8 JSON JWT header/payload
        }
      }
    }

    return node;
  }

  function parseValue(path) {
    skipWhitespace();
    if (pos >= len) fail('Unexpected end of JSON input');
    const ch = text[pos];

    if (ch === '{') {
      advance(1);
      skipWhitespace();
      const entries = [];
      const seenKeys = new Set();
      if (pos < len && text[pos] === '}') {
        advance(1);
        return { type: 'object', entries, path };
      }
      while (pos < len) {
        skipWhitespace();
        if (text[pos] !== '"') fail('Expected quoted property name in object');
        const keyTok = parseStringToken();
        const childPath = formatJsonPath(path, keyTok.value);
        if (seenKeys.has(keyTok.value)) {
          duplicateKeys.push({ path: childPath, key: keyTok.value });
        }
        seenKeys.add(keyTok.value);
        skipWhitespace();
        if (text[pos] !== ':') fail("Expected ':' after property name");
        advance(1);
        const valNode = parseValue(childPath);
        entries.push({
          key: keyTok.value,
          rawKey: keyTok.raw,
          value: valNode,
          path: childPath,
        });
        skipWhitespace();
        if (text[pos] === ',') {
          advance(1);
          skipWhitespace();
          if (pos < len && text[pos] === '}') {
            fail('Trailing comma in JSON object is not valid RFC 8259');
          }
          continue;
        }
        if (text[pos] === '}') {
          advance(1);
          return { type: 'object', entries, path };
        }
        fail("Expected ',' or '}' in object");
      }
      fail('Unterminated JSON object');
    }

    if (ch === '[') {
      advance(1);
      skipWhitespace();
      const items = [];
      if (pos < len && text[pos] === ']') {
        advance(1);
        return { type: 'array', items, path };
      }
      let idx = 0;
      while (pos < len) {
        const itemPath = formatJsonPath(path, idx);
        items.push(parseValue(itemPath));
        idx += 1;
        skipWhitespace();
        if (text[pos] === ',') {
          advance(1);
          skipWhitespace();
          if (pos < len && text[pos] === ']') {
            fail('Trailing comma in JSON array is not valid RFC 8259');
          }
          continue;
        }
        if (text[pos] === ']') {
          advance(1);
          return { type: 'array', items, path };
        }
        fail("Expected ',' or ']' in array");
      }
      fail('Unterminated JSON array');
    }

    if (ch === '"') {
      const strTok = parseStringToken();
      return inspectStringExtras(strTok.value, strTok.raw, path);
    }

    if (ch === 't') {
      if (text.slice(pos, pos + 4) === 'true') {
        advance(4);
        return { type: 'boolean', value: true, raw: 'true', path };
      }
      fail("Invalid literal starting with 't'");
    }

    if (ch === 'f') {
      if (text.slice(pos, pos + 5) === 'false') {
        advance(5);
        return { type: 'boolean', value: false, raw: 'false', path };
      }
      fail("Invalid literal starting with 'f'");
    }

    if (ch === 'n') {
      if (text.slice(pos, pos + 4) === 'null') {
        advance(4);
        return { type: 'null', value: null, raw: 'null', path };
      }
      fail("Invalid literal starting with 'n'");
    }

    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      return parseNumberNode(path);
    }

    fail(`Unexpected token '${ch}'`);
  }

  const ast = parseValue(rootPath);
  skipWhitespace();
  if (pos !== len) {
    fail(`Unexpected trailing token '${text[pos]}'`);
  }

  return {
    ast,
    hazards,
    snowflakes,
    unescapedStrings,
    jwtPreviews,
    duplicateKeys,
  };
}

export function astToSafePreviewValue(node, expandUnescaped = false) {
  if (!node) return null;
  switch (node.type) {
    case 'object': {
      const obj = {};
      for (const entry of node.entries) {
        obj[entry.key] = astToSafePreviewValue(entry.value, expandUnescaped);
      }
      return obj;
    }
    case 'array':
      return node.items.map((it) => astToSafePreviewValue(it, expandUnescaped));
    case 'string':
      if (expandUnescaped && node.unescapedAst) {
        return astToSafePreviewValue(node.unescapedAst, true);
      }
      return node.value;
    case 'number':
      return node.isUnsafe ? `${node.raw}` : Number(node.raw);
    case 'boolean':
      return node.value;
    case 'null':
      return null;
    default:
      return null;
  }
}

/**
 * Serializes a lossless AST back to valid JSON text without IEEE-754 rounding.
 * @param {object} node
 * @param {object} options
 * @param {number} [options.indent=2] - 0 for compact single-line JSON (used in JSONL & RFC 6902)
 * @param {boolean} [options.expandUnescaped=false] - Replace stringified JSON strings with expanded AST
 * @param {boolean} [options.quoteUnsafeNumbers=false] - Wrap unsafe int64/decimal literals as JSON strings for safe JSON.parse()
 */
export function serializeLosslessAst(node, options = {}) {
  const indentSize = options.indent ?? 2;
  const expandUnescaped = Boolean(options.expandUnescaped);
  const quoteUnsafeNumbers = Boolean(options.quoteUnsafeNumbers);

  function render(curr, depth) {
    switch (curr.type) {
      case 'null':
        return 'null';
      case 'boolean':
        return curr.value ? 'true' : 'false';
      case 'number':
        return quoteUnsafeNumbers && curr.isUnsafe ? JSON.stringify(curr.raw) : curr.raw;
      case 'string':
        if (expandUnescaped && curr.unescapedAst) {
          return render(curr.unescapedAst, depth);
        }
        return JSON.stringify(curr.value);
      case 'array': {
        if (curr.items.length === 0) return '[]';
        if (indentSize <= 0) {
          return `[${curr.items.map((it) => render(it, depth + 1)).join(',')}]`;
        }
        const pad = ' '.repeat((depth + 1) * indentSize);
        const closePad = ' '.repeat(depth * indentSize);
        const body = curr.items.map((it) => `${pad}${render(it, depth + 1)}`).join(',\n');
        return `[\n${body}\n${closePad}]`;
      }
      case 'object': {
        if (curr.entries.length === 0) return '{}';
        if (indentSize <= 0) {
          return `{${curr.entries.map((e) => `${JSON.stringify(e.key)}:${render(e.value, depth + 1)}`).join(',')}}`;
        }
        const pad = ' '.repeat((depth + 1) * indentSize);
        const closePad = ' '.repeat(depth * indentSize);
        const body = curr.entries
          .map((e) => `${pad}${JSON.stringify(e.key)}: ${render(e.value, depth + 1)}`)
          .join(',\n');
        return `{\n${body}\n${closePad}}`;
      }
      default:
        return 'null';
    }
  }

  return render(node, 0);
}

/**
 * Multi-sample Union Schema Inferencer + 5-Target Codegen:
 *  1) TypeScript `interface`
 *  2) Zod v3 `z.object(...)`
 *  3) Go `struct`
 *  4) PostgreSQL `CREATE TABLE`
 *  5) JSON Schema Draft 2020-12
 */
function toPascalCase(str) {
  const cleaned = String(str || 'Record')
    .replace(/[^A-Za-z0-9]+/g, ' ')
    .trim();
  if (!cleaned) return 'Item';
  const pascal = cleaned
    .split(/\s+/)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join('');
  return /^[0-9]/.test(pascal) ? `Field${pascal}` : pascal;
}

function toSnakeCase(str) {
  const s = String(str || 'col')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase();
  const base = s || 'col_value';
  return /^[0-9]/.test(base) ? `c_${base}` : base;
}

function classifyStringSemantic(val, jwtPreview) {
  if (jwtPreview) return 'jwt';
  if (UUID_RE.test(val)) return 'uuid';
  if (ISO_DATETIME_RE.test(val)) return 'iso_datetime';
  if (ISO_DATE_RE.test(val)) return 'iso_date';
  return 'string';
}

function createEmptyStats() {
  return {
    seenCount: 0,
    nullCount: 0,
    boolCount: 0,
    numKinds: new Set(),
    strKinds: new Set(),
    arrayItemStats: null,
    arraySeenCount: 0,
    objectPropMap: null,
    objectSampleCount: 0,
    fieldOrder: [],
    exampleUnsafeRaw: null,
  };
}

function absorbAstIntoStats(stats, node, expandUnescaped = true) {
  if (!node) return;
  if (node.type === 'string' && expandUnescaped && node.unescapedAst) {
    absorbAstIntoStats(stats, node.unescapedAst, expandUnescaped);
    return;
  }

  stats.seenCount += 1;
  switch (node.type) {
    case 'null':
      stats.nullCount += 1;
      break;
    case 'boolean':
      stats.boolCount += 1;
      break;
    case 'number':
      stats.numKinds.add(node.numericKind);
      if (node.isUnsafe && !stats.exampleUnsafeRaw) {
        stats.exampleUnsafeRaw = node.raw;
      }
      break;
    case 'string':
      stats.strKinds.add(classifyStringSemantic(node.value, node.jwtPreview));
      break;
    case 'array':
      stats.arraySeenCount += 1;
      if (!stats.arrayItemStats) stats.arrayItemStats = createEmptyStats();
      for (const item of node.items) {
        absorbAstIntoStats(stats.arrayItemStats, item, expandUnescaped);
      }
      break;
    case 'object':
      stats.objectSampleCount += 1;
      if (!stats.objectPropMap) stats.objectPropMap = new Map();
      for (const entry of node.entries) {
        if (!stats.objectPropMap.has(entry.key)) {
          stats.objectPropMap.set(entry.key, createEmptyStats());
          stats.fieldOrder.push(entry.key);
        }
        absorbAstIntoStats(stats.objectPropMap.get(entry.key), entry.value, expandUnescaped);
      }
      break;
    default:
      break;
  }
}

function resolveNumericCategory(numKinds) {
  if (numKinds.size === 0) return null;
  if (numKinds.has('decimal_unsafe')) return 'decimal_unsafe';
  const hasFloat = numKinds.has('float64');
  const hasUnsafeInt =
    numKinds.has('int64_unsafe') || numKinds.has('uint64_unsafe') || numKinds.has('bigint_unsafe');
  if (hasFloat && hasUnsafeInt) return 'decimal_unsafe';
  if (hasFloat) return 'float64';
  if (numKinds.has('bigint_unsafe')) return 'bigint_unsafe';
  if (numKinds.has('uint64_unsafe')) {
    return numKinds.has('int32') || numKinds.has('int53') || numKinds.has('int64_unsafe')
      ? 'uint64_unsafe'
      : 'uint64_unsafe';
  }
  if (numKinds.has('int64_unsafe')) return 'int64_unsafe';
  if (numKinds.has('int53')) return 'int53';
  return 'int32';
}

function resolveStringCategory(strKinds) {
  if (strKinds.size === 0) return null;
  if (strKinds.size === 1) return [...strKinds][0];
  if (strKinds.size === 2 && strKinds.has('iso_date') && strKinds.has('iso_datetime')) {
    return 'iso_datetime';
  }
  return 'string';
}

export function inferSchemaAndCodegen(astList, options = {}) {
  const rootName = toPascalCase(options.rootName || 'RootRecord');
  const tableName = toSnakeCase(options.tableName || 'json_records');
  const expandUnescaped = options.expandUnescaped !== false;

  // Normalize sample AST list: if a single root array was passed, infer across its elements
  let samples = astList;
  let rootIsArray = false;
  if (astList.length === 1) {
    const first = astList[0];
    const effective = first.type === 'string' && expandUnescaped && first.unescapedAst ? first.unescapedAst : first;
    if (effective.type === 'array' && effective.items.length > 0) {
      samples = effective.items;
      rootIsArray = true;
    }
  }

  const rootStats = createEmptyStats();
  for (const s of samples) {
    absorbAstIntoStats(rootStats, s, expandUnescaped);
  }

  const tsDecls = [];
  const zodDecls = [];
  const goDecls = [];
  const usedNames = new Set();

  function allocTypeName(hint) {
    let candidate = toPascalCase(hint);
    if (!usedNames.has(candidate)) {
      usedNames.add(candidate);
      return candidate;
    }
    let idx = 2;
    while (usedNames.has(`${candidate}${idx}`)) idx += 1;
    const finalName = `${candidate}${idx}`;
    usedNames.add(finalName);
    return finalName;
  }

  function buildDescriptor(stats, nameHint, parentCount) {
    const isOptional = parentCount > 0 && stats.seenCount < parentCount;
    const isNullable = stats.nullCount > 0;
    const numCat = resolveNumericCategory(stats.numKinds);
    const strCat = resolveStringCategory(stats.strKinds);
    const hasBool = stats.boolCount > 0;
    const hasArray = stats.arraySeenCount > 0;
    const hasObj = stats.objectSampleCount > 0;

    const tsVariants = [];
    const zodVariants = [];
    const jsonSchemaVariants = [];
    let hazardComment = null;

    if (numCat) {
      if (numCat === 'int64_unsafe' || numCat === 'uint64_unsafe' || numCat === 'bigint_unsafe') {
        tsVariants.push('string | bigint');
        zodVariants.push('z.union([z.string().regex(/^-?\\d+$/), z.bigint()])');
        jsonSchemaVariants.push({
          type: 'integer',
          format: numCat === 'uint64_unsafe' ? 'uint64' : 'int64',
          'x-js-unsafe-int64': true,
        });
        hazardComment = `UNSAFE ${numCat.replace('_unsafe', '')} (> Number.MAX_SAFE_INTEGER${
          stats.exampleUnsafeRaw ? `, e.g. ${stats.exampleUnsafeRaw}` : ''
        }): raw JSON number rounds in JSON.parse(); use string | bigint`;
      } else if (numCat === 'decimal_unsafe') {
        tsVariants.push('string');
        zodVariants.push('z.string().regex(/^-?\\d+(?:\\.\\d+)?(?:[eE][+-]?\\d+)?$/)');
        jsonSchemaVariants.push({
          type: 'number',
          format: 'decimal',
          'x-js-unsafe-decimal': true,
        });
        hazardComment = `UNSAFE arbitrary-precision decimal${
          stats.exampleUnsafeRaw ? ` (e.g. ${stats.exampleUnsafeRaw})` : ''
        }: loses accuracy in IEEE-754 float64`;
      } else if (numCat === 'int32' || numCat === 'int53') {
        tsVariants.push('number');
        zodVariants.push('z.number().int()');
        jsonSchemaVariants.push({
          type: 'integer',
          format: numCat === 'int32' ? 'int32' : 'int64',
        });
      } else {
        tsVariants.push('number');
        zodVariants.push('z.number()');
        jsonSchemaVariants.push({ type: 'number' });
      }
    }

    if (strCat) {
      tsVariants.push('string');
      if (strCat === 'uuid') {
        zodVariants.push('z.string().uuid()');
        jsonSchemaVariants.push({ type: 'string', format: 'uuid' });
      } else if (strCat === 'iso_datetime') {
        zodVariants.push('z.string().datetime({ offset: true })');
        jsonSchemaVariants.push({ type: 'string', format: 'date-time' });
      } else if (strCat === 'iso_date') {
        zodVariants.push('z.string().date()');
        jsonSchemaVariants.push({ type: 'string', format: 'date' });
      } else {
        zodVariants.push('z.string()');
        jsonSchemaVariants.push({ type: 'string' });
      }
    }

    if (hasBool) {
      tsVariants.push('boolean');
      zodVariants.push('z.boolean()');
      jsonSchemaVariants.push({ type: 'boolean' });
    }

    let subObjName = null;
    if (hasObj && stats.objectPropMap) {
      subObjName = emitObjectModel(stats, nameHint);
      tsVariants.push(subObjName);
      zodVariants.push(`${subObjName}Schema`);
      jsonSchemaVariants.push(buildJsonSchemaObject(stats, `${nameHint}Item`));
    }

    if (hasArray) {
      if (!stats.arrayItemStats || stats.arrayItemStats.seenCount === 0) {
        tsVariants.push('unknown[]');
        zodVariants.push('z.array(z.unknown())');
        jsonSchemaVariants.push({ type: 'array', items: {} });
      } else {
        const elemDesc = buildDescriptor(stats.arrayItemStats, `${nameHint}Item`, 0);
        const needParens = elemDesc.tsType.includes(' | ');
        tsVariants.push(needParens ? `(${elemDesc.tsType})[]` : `${elemDesc.tsType}[]`);
        zodVariants.push(`z.array(${elemDesc.zodExpr})`);
        jsonSchemaVariants.push({ type: 'array', items: elemDesc.jsonSchema });
        if (elemDesc.hazardComment && !hazardComment) {
          hazardComment = elemDesc.hazardComment;
        }
      }
    }

    // Dedup TypeScript union parts
    const uniqueTs = [...new Set(tsVariants.flatMap((t) => t.split(' | ')))];
    if (uniqueTs.length === 0) {
      if (isNullable) {
        uniqueTs.push('null');
      } else {
        uniqueTs.push('unknown');
      }
    } else if (isNullable && !uniqueTs.includes('null')) {
      uniqueTs.push('null');
    }

    const tsType = uniqueTs.join(' | ');

    let zodExpr;
    if (zodVariants.length === 0) {
      zodExpr = isNullable ? 'z.null()' : 'z.unknown()';
    } else if (zodVariants.length === 1) {
      zodExpr = isNullable ? `${zodVariants[0]}.nullable()` : zodVariants[0];
    } else {
      zodExpr = `z.union([${zodVariants.join(', ')}])`;
      if (isNullable) zodExpr = `${zodExpr}.nullable()`;
    }
    if (isOptional) {
      zodExpr = `${zodExpr}.optional()`;
    }

    // Go type resolution
    let goBase = 'any';
    const activeKindsCount =
      (numCat ? 1 : 0) + (strCat ? 1 : 0) + (hasBool ? 1 : 0) + (hasObj ? 1 : 0) + (hasArray ? 1 : 0);
    if (activeKindsCount === 1) {
      if (numCat === 'int32') goBase = 'int';
      else if (numCat === 'int53' || numCat === 'int64_unsafe') goBase = 'int64';
      else if (numCat === 'uint64_unsafe') goBase = 'uint64';
      else if (numCat === 'bigint_unsafe' || numCat === 'decimal_unsafe') goBase = 'json.Number';
      else if (numCat === 'float64') goBase = 'float64';
      else if (strCat === 'iso_datetime') goBase = 'time.Time';
      else if (strCat) goBase = 'string';
      else if (hasBool) goBase = 'bool';
      else if (hasObj && subObjName) goBase = subObjName;
      else if (hasArray) {
        if (!stats.arrayItemStats || stats.arrayItemStats.seenCount === 0) {
          goBase = '[]any';
        } else {
          const itemDesc = buildDescriptor(stats.arrayItemStats, `${nameHint}Item`, 0);
          goBase = `[]${itemDesc.goType}`;
        }
      }
    } else if (activeKindsCount > 1 && numCat && strCat && !hasBool && !hasObj && !hasArray) {
      goBase = 'json.Number';
    }

    const needsGoPtr =
      (isNullable || isOptional) &&
      goBase !== 'any' &&
      !goBase.startsWith('[]') &&
      !goBase.startsWith('map[');
    const goType = needsGoPtr ? `*${goBase}` : goBase;

    // PostgreSQL column type resolution
    let pgType = 'JSONB';
    if (activeKindsCount === 1) {
      if (numCat === 'int32') pgType = 'INTEGER';
      else if (numCat === 'int53' || numCat === 'int64_unsafe') pgType = 'BIGINT';
      else if (numCat === 'uint64_unsafe' || numCat === 'bigint_unsafe' || numCat === 'decimal_unsafe')
        pgType = 'NUMERIC';
      else if (numCat === 'float64') pgType = 'DOUBLE PRECISION';
      else if (strCat === 'uuid') pgType = 'UUID';
      else if (strCat === 'iso_datetime') pgType = 'TIMESTAMPTZ';
      else if (strCat === 'iso_date') pgType = 'DATE';
      else if (strCat) pgType = 'TEXT';
      else if (hasBool) pgType = 'BOOLEAN';
      else pgType = 'JSONB';
    } else if (activeKindsCount === 0) {
      pgType = 'TEXT';
    }

    // JSON Schema Draft 2020-12 node
    let jsonSchema;
    if (jsonSchemaVariants.length === 0) {
      jsonSchema = isNullable ? { type: 'null' } : {};
    } else if (jsonSchemaVariants.length === 1) {
      const base = { ...jsonSchemaVariants[0] };
      if (isNullable && typeof base.type === 'string') {
        base.type = [base.type, 'null'];
      } else if (isNullable) {
        jsonSchema = { anyOf: [base, { type: 'null' }] };
      }
      if (!jsonSchema) jsonSchema = base;
    } else {
      const branches = [...jsonSchemaVariants];
      if (isNullable) branches.push({ type: 'null' });
      jsonSchema = { anyOf: branches };
    }

    return {
      isOptional,
      isNullable,
      tsType,
      zodExpr,
      goType,
      pgType,
      jsonSchema,
      hazardComment,
    };
  }

  function buildJsonSchemaObject(stats, hint) {
    const properties = {};
    const required = [];
    for (const key of stats.fieldOrder) {
      const propStats = stats.objectPropMap.get(key);
      const desc = buildDescriptor(propStats, `${hint}_${key}`, stats.objectSampleCount);
      properties[key] = desc.jsonSchema;
      if (!desc.isOptional) {
        required.push(key);
      }
    }
    const schemaObj = {
      type: 'object',
      properties,
      additionalProperties: false,
    };
    if (required.length > 0) schemaObj.required = required;
    return schemaObj;
  }

  function emitObjectModel(stats, rawHint) {
    const typeName = allocTypeName(rawHint);
    const tsLines = [`export interface ${typeName} {`];
    const zodLines = [`export const ${typeName}Schema = z.object({`];
    const goLines = [`type ${typeName} struct {`];
    const usedGoFields = new Set();

    for (const key of stats.fieldOrder) {
      const propStats = stats.objectPropMap.get(key);
      const desc = buildDescriptor(propStats, `${typeName}_${key}`, stats.objectSampleCount);
      const tsKey = IDENT_RE.test(key) ? key : JSON.stringify(key);
      if (desc.hazardComment) {
        tsLines.push(`  /** ⚠️ ${desc.hazardComment} */`);
      }
      tsLines.push(`  ${tsKey}${desc.isOptional ? '?' : ''}: ${desc.tsType};`);

      const zodKey = IDENT_RE.test(key) ? key : JSON.stringify(key);
      const zodLineSuffix = desc.hazardComment ? ` // ⚠️ ${desc.hazardComment}` : '';
      zodLines.push(`  ${zodKey}: ${desc.zodExpr},${zodLineSuffix}`);

      let goField = toPascalCase(key);
      if (usedGoFields.has(goField)) {
        let n = 2;
        while (usedGoFields.has(`${goField}${n}`)) n += 1;
        goField = `${goField}${n}`;
      }
      usedGoFields.add(goField);
      const tagOpt = desc.isOptional ? ',omitempty' : '';
      const goComment = desc.hazardComment ? ` // ⚠️ ${desc.hazardComment}` : '';
      goLines.push(`  ${goField} ${desc.goType} \`json:"${key.replace(/"/g, '\\"')}${tagOpt}"\`${goComment}`);
    }

    tsLines.push('}');
    zodLines.push('});');
    goLines.push('}');

    tsDecls.push(tsLines.join('\n'));
    zodDecls.push(zodLines.join('\n'));
    goDecls.push(goLines.join('\n'));
    return typeName;
  }

  let postgresDdl = '';
  let jsonSchemaRoot = {};

  if (rootStats.objectSampleCount > 0 && rootStats.objectPropMap) {
    const mainName = emitObjectModel(rootStats, rootName);
    if (rootIsArray) {
      tsDecls.push(`export type ${mainName}List = ${mainName}[];`);
      zodDecls.push(`export const ${mainName}ListSchema = z.array(${mainName}Schema);`);
    }

    // Build PostgreSQL CREATE TABLE from root object fields
    const pgCols = [];
    const usedSqlCols = new Set();
    for (const key of rootStats.fieldOrder) {
      const propStats = rootStats.objectPropMap.get(key);
      const desc = buildDescriptorWithNoSideEffects(propStats, rootStats.objectSampleCount);
      let sqlCol = toSnakeCase(key);
      if (usedSqlCols.has(sqlCol)) {
        let idx = 2;
        while (usedSqlCols.has(`${sqlCol}_${idx}`)) idx += 1;
        sqlCol = `${sqlCol}_${idx}`;
      }
      usedSqlCols.add(sqlCol);
      const notNull = !desc.isOptional && !desc.isNullable ? ' NOT NULL' : '';
      const pkHint =
        (key === 'id' || key === `${tableName}_id`) && !desc.isOptional && !desc.isNullable ? ' PRIMARY KEY' : '';
      const commentSuffix = desc.isUnsafeInt64 ? ' -- Lossless 64-bit integer' : '';
      pgCols.push(`  "${sqlCol}" ${desc.pgType}${notNull}${pkHint},${commentSuffix}`);
    }
    if (pgCols.length > 0) {
      const lastIdx = pgCols.length - 1;
      pgCols[lastIdx] = pgCols[lastIdx].replace(/,(\s*(?:--.*)?)$/, '$1');
    } else {
      pgCols.push('  "payload" JSONB NOT NULL');
    }
    postgresDdl = [`CREATE TABLE IF NOT EXISTS "${tableName}" (`, ...pgCols, ');'].join('\n');

    const objSchema = buildJsonSchemaObjectNoEmit(rootStats);
    jsonSchemaRoot = {
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      title: rootIsArray ? `${mainName}List` : mainName,
      ...(rootIsArray ? { type: 'array', items: objSchema } : objSchema),
    };
  } else {
    const fallback = buildDescriptor(rootStats, rootName, 0);
    tsDecls.push(`export type ${rootName} = ${rootIsArray ? `(${fallback.tsType})[]` : fallback.tsType};`);
    zodDecls.push(
      `export const ${rootName}Schema = ${rootIsArray ? `z.array(${fallback.zodExpr})` : fallback.zodExpr};`
    );
    goDecls.push(`type ${rootName} ${rootIsArray ? `[]${fallback.goType}` : fallback.goType}`);
    postgresDdl = `CREATE TABLE IF NOT EXISTS "${tableName}" (\n  "payload" JSONB NOT NULL\n);`;
    jsonSchemaRoot = {
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      title: rootName,
      ...(rootIsArray ? { type: 'array', items: fallback.jsonSchema } : fallback.jsonSchema),
    };
  }

  function buildDescriptorWithNoSideEffects(propStats, parentCount) {
    const isOptional = parentCount > 0 && propStats.seenCount < parentCount;
    const isNullable = propStats.nullCount > 0;
    const numCat = resolveNumericCategory(propStats.numKinds);
    const strCat = resolveStringCategory(propStats.strKinds);
    const hasBool = propStats.boolCount > 0;
    const hasObj = propStats.objectSampleCount > 0;
    const hasArray = propStats.arraySeenCount > 0;
    const activeKindsCount =
      (numCat ? 1 : 0) + (strCat ? 1 : 0) + (hasBool ? 1 : 0) + (hasObj ? 1 : 0) + (hasArray ? 1 : 0);

    let pgType = 'JSONB';
    if (activeKindsCount === 1) {
      if (numCat === 'int32') pgType = 'INTEGER';
      else if (numCat === 'int53' || numCat === 'int64_unsafe') pgType = 'BIGINT';
      else if (numCat === 'uint64_unsafe' || numCat === 'bigint_unsafe' || numCat === 'decimal_unsafe')
        pgType = 'NUMERIC';
      else if (numCat === 'float64') pgType = 'DOUBLE PRECISION';
      else if (strCat === 'uuid') pgType = 'UUID';
      else if (strCat === 'iso_datetime') pgType = 'TIMESTAMPTZ';
      else if (strCat === 'iso_date') pgType = 'DATE';
      else if (strCat) pgType = 'TEXT';
      else if (hasBool) pgType = 'BOOLEAN';
    } else if (activeKindsCount === 0) {
      pgType = 'TEXT';
    }
    return {
      isOptional,
      isNullable,
      pgType,
      isUnsafeInt64: numCat === 'int64_unsafe' || numCat === 'uint64_unsafe',
    };
  }

  function buildJsonSchemaObjectNoEmit(stats) {
    const properties = {};
    const required = [];
    for (const key of stats.fieldOrder) {
      const ps = stats.objectPropMap.get(key);
      properties[key] = buildJsonSchemaNodePure(ps);
      if (ps.seenCount >= stats.objectSampleCount) {
        required.push(key);
      }
    }
    const out = {
      type: 'object',
      properties,
      additionalProperties: false,
    };
    if (required.length > 0) out.required = required;
    return out;
  }

  function buildJsonSchemaNodePure(ps) {
    const isNullable = ps.nullCount > 0;
    const numCat = resolveNumericCategory(ps.numKinds);
    const strCat = resolveStringCategory(ps.strKinds);
    const variants = [];

    if (numCat) {
      if (numCat === 'int64_unsafe' || numCat === 'uint64_unsafe' || numCat === 'bigint_unsafe') {
        variants.push({
          type: 'integer',
          format: numCat === 'uint64_unsafe' ? 'uint64' : 'int64',
          'x-js-unsafe-int64': true,
        });
      } else if (numCat === 'decimal_unsafe') {
        variants.push({ type: 'number', format: 'decimal', 'x-js-unsafe-decimal': true });
      } else if (numCat === 'int32' || numCat === 'int53') {
        variants.push({ type: 'integer', format: numCat === 'int32' ? 'int32' : 'int64' });
      } else {
        variants.push({ type: 'number' });
      }
    }
    if (strCat) {
      if (strCat === 'uuid') variants.push({ type: 'string', format: 'uuid' });
      else if (strCat === 'iso_datetime') variants.push({ type: 'string', format: 'date-time' });
      else if (strCat === 'iso_date') variants.push({ type: 'string', format: 'date' });
      else variants.push({ type: 'string' });
    }
    if (ps.boolCount > 0) variants.push({ type: 'boolean' });
    if (ps.objectSampleCount > 0 && ps.objectPropMap) {
      variants.push(buildJsonSchemaObjectNoEmit(ps));
    }
    if (ps.arraySeenCount > 0) {
      variants.push({
        type: 'array',
        items: ps.arrayItemStats && ps.arrayItemStats.seenCount > 0 ? buildJsonSchemaNodePure(ps.arrayItemStats) : {},
      });
    }

    if (variants.length === 0) return isNullable ? { type: 'null' } : {};
    if (variants.length === 1) {
      const single = { ...variants[0] };
      if (isNullable && typeof single.type === 'string') {
        single.type = [single.type, 'null'];
        return single;
      }
      return isNullable ? { anyOf: [single, { type: 'null' }] } : single;
    }
    if (isNullable) variants.push({ type: 'null' });
    return { anyOf: variants };
  }

  const goSourceText = goDecls.join('\n\n');
  const goImports = [];
  if (/\bjson\.Number\b/.test(goSourceText)) goImports.push('"encoding/json"');
  if (/\btime\.Time\b/.test(goSourceText)) goImports.push('"time"');
  const goHeader =
    goImports.length > 0
      ? `package model\n\nimport (\n${goImports.map((i) => `  ${i}`).join('\n')}\n)\n\n`
      : 'package model\n\n';

  return {
    sampleCount: samples.length,
    fieldCount: rootStats.fieldOrder.length,
    typescript: tsDecls.join('\n\n'),
    zod: `import { z } from 'zod';\n\n${zodDecls.join('\n\n')}\n\nexport type ${rootName} = z.infer<typeof ${rootName}Schema>;`,
    go: `${goHeader}${goSourceText}`,
    postgres: postgresDdl,
    jsonSchema: JSON.stringify(jsonSchemaRoot, null, 2),
  };
}

/**
 * Unified JSON / JSONL stream inspector (handles 1,000+ NDJSON rows cleanly).
 */
export function inspectJsonPayload(rawInput, options = {}) {
  const input = typeof rawInput === 'string' && rawInput.charCodeAt(0) === 0xfeff ? rawInput.slice(1) : String(rawInput || '');
  const trimmed = input.trim();
  if (!trimmed) {
    throw new SyntaxError('Input is empty — paste a JSON document or multi-line .jsonl stream');
  }

  const expandUnescaped = options.expandUnescaped !== false;
  const forceFormat = options.format || 'auto';

  if (forceFormat !== 'jsonl') {
    try {
      const single = parseLosslessAst(trimmed, options);
      const schema = inferSchemaAndCodegen([single.ast], {
        rootName: options.rootName || 'RootRecord',
        tableName: options.tableName || 'json_records',
        expandUnescaped,
      });
      return {
        ok: true,
        format: 'json',
        rowCount: single.ast.type === 'array' ? single.ast.items.length : 1,
        lineErrors: [],
        hazards: single.hazards,
        snowflakes: single.snowflakes,
        unescapedStrings: single.unescapedStrings,
        jwtPreviews: single.jwtPreviews,
        duplicateKeys: single.duplicateKeys,
        formattedLossless: serializeLosslessAst(single.ast, {
          indent: 2,
          expandUnescaped,
          quoteUnsafeNumbers: false,
        }),
        formattedSafeQuoted: serializeLosslessAst(single.ast, {
          indent: 2,
          expandUnescaped,
          quoteUnsafeNumbers: true,
        }),
        schema,
      };
    } catch (singleErr) {
      if (forceFormat === 'json') {
        throw singleErr;
      }
      // Fall through to check if multi-line .jsonl / NDJSON
      const rawLines = input.split(/\r?\n/);
      const nonEmptyLines = rawLines.filter((l) => l.trim().length > 0);
      if (nonEmptyLines.length <= 1) {
        throw singleErr;
      }
    }
  }

  // Multi-line .jsonl / NDJSON stream parsing
  const rawLines = input.split(/\r?\n/);
  const rowAsts = [];
  const allHazards = [];
  const allSnowflakes = [];
  const allUnescaped = [];
  const allJwts = [];
  const allDupKeys = [];
  const lineErrors = [];
  let rowIdx = 0;

  for (let i = 0; i < rawLines.length; i += 1) {
    const lineText = rawLines[i].trim();
    if (!lineText) continue;
    const rowPath = `$[${rowIdx}]`;
    try {
      const parsed = parseLosslessAst(lineText, {
        ...options,
        basePath: rowPath,
      });
      rowAsts.push(parsed.ast);
      for (const h of parsed.hazards) allHazards.push({ ...h, line: i + 1 });
      for (const sf of parsed.snowflakes) allSnowflakes.push({ ...sf, line: i + 1 });
      for (const u of parsed.unescapedStrings) allUnescaped.push({ ...u, line: i + 1 });
      for (const j of parsed.jwtPreviews) allJwts.push({ ...j, line: i + 1 });
      for (const d of parsed.duplicateKeys) allDupKeys.push({ ...d, line: i + 1 });
      rowIdx += 1;
    } catch (err) {
      if (options.strictJsonl) {
        const wrapped = new SyntaxError(`JSONL line ${i + 1}: ${err.message}`);
        wrapped.line = i + 1;
        throw wrapped;
      }
      lineErrors.push({
        line: i + 1,
        message: err.message,
        snippet: lineText.slice(0, 120),
      });
    }
  }

  if (rowAsts.length === 0) {
    const firstErr = lineErrors[0];
    throw new SyntaxError(firstErr ? `Invalid JSON / JSONL at line ${firstErr.line}: ${firstErr.message}` : 'No valid JSONL rows found');
  }

  const schema = inferSchemaAndCodegen(rowAsts, {
    rootName: options.rootName || 'LogEvent',
    tableName: options.tableName || 'jsonl_events',
    expandUnescaped,
  });

  const formattedLossless = rowAsts
    .map((ast) =>
      serializeLosslessAst(ast, {
        indent: 0,
        expandUnescaped,
        quoteUnsafeNumbers: false,
      })
    )
    .join('\n');

  const formattedSafeQuoted = rowAsts
    .map((ast) =>
      serializeLosslessAst(ast, {
        indent: 0,
        expandUnescaped,
        quoteUnsafeNumbers: true,
      })
    )
    .join('\n');

  return {
    ok: lineErrors.length === 0,
    format: 'jsonl',
    rowCount: rowAsts.length,
    lineErrors,
    hazards: allHazards,
    snowflakes: allSnowflakes,
    unescapedStrings: allUnescaped,
    jwtPreviews: allJwts,
    duplicateKeys: allDupKeys,
    formattedLossless,
    formattedSafeQuoted,
    schema,
  };
}

/**
 * Lossless RFC 6902 JSON Patch Diff (`add` / `remove` / `replace`).
 * Catches 1-ULP int64 mutations (e.g. `1861928374659182593` -> `1861928374659182594`)
 * that `JSON.parse()` silently collapses into identical IEEE-754 float64 values.
 */
function unwrapEffectiveAst(node, expandUnescaped) {
  if (expandUnescaped && node.type === 'string' && node.unescapedAst) {
    return unwrapEffectiveAst(node.unescapedAst, true);
  }
  return node;
}

export function astLosslessEqual(a, b, expandUnescaped = false) {
  const left = unwrapEffectiveAst(a, expandUnescaped);
  const right = unwrapEffectiveAst(b, expandUnescaped);
  if (left.type !== right.type) return false;
  switch (left.type) {
    case 'null':
      return true;
    case 'boolean':
      return left.value === right.value;
    case 'string':
      return left.value === right.value;
    case 'number':
      return canonicalDecimalKey(left.raw) === canonicalDecimalKey(right.raw);
    case 'array':
      if (left.items.length !== right.items.length) return false;
      for (let i = 0; i < left.items.length; i += 1) {
        if (!astLosslessEqual(left.items[i], right.items[i], expandUnescaped)) return false;
      }
      return true;
    case 'object': {
      if (left.entries.length !== right.entries.length) return false;
      const rightMap = new Map(right.entries.map((e) => [e.key, e.value]));
      for (const e of left.entries) {
        if (!rightMap.has(e.key)) return false;
        if (!astLosslessEqual(e.value, rightMap.get(e.key), expandUnescaped)) return false;
      }
      return true;
    }
    default:
      return false;
  }
}

export function diffLosslessJson(leftSource, rightSource, options = {}) {
  const expandUnescaped = Boolean(options.expandUnescaped);
  const leftParsed = parseLosslessAst(leftSource, { unescapeStrings: expandUnescaped });
  const rightParsed = parseLosslessAst(rightSource, { unescapeStrings: expandUnescaped });

  const operations = [];

  function walk(aRaw, bRaw, pointer) {
    const a = unwrapEffectiveAst(aRaw, expandUnescaped);
    const b = unwrapEffectiveAst(bRaw, expandUnescaped);

    if (astLosslessEqual(a, b, expandUnescaped)) return;

    if (a.type === 'object' && b.type === 'object') {
      const aMap = new Map(a.entries.map((e) => [e.key, e.value]));
      const bMap = new Map(b.entries.map((e) => [e.key, e.value]));

      for (const entry of a.entries) {
        if (!bMap.has(entry.key)) {
          operations.push({
            op: 'remove',
            path: joinJsonPointer(pointer, entry.key),
            rawBefore: serializeLosslessAst(entry.value, { indent: 0, expandUnescaped }),
            rawAfter: null,
            missedByJsonParse: false,
          });
        }
      }

      for (const entry of b.entries) {
        const childPtr = joinJsonPointer(pointer, entry.key);
        if (!aMap.has(entry.key)) {
          operations.push({
            op: 'add',
            path: childPtr,
            valueAst: entry.value,
            rawBefore: null,
            rawAfter: serializeLosslessAst(entry.value, { indent: 0, expandUnescaped }),
            missedByJsonParse: false,
          });
        } else {
          walk(aMap.get(entry.key), entry.value, childPtr);
        }
      }
      return;
    }

    if (a.type === 'array' && b.type === 'array') {
      const common = Math.min(a.items.length, b.items.length);
      for (let i = 0; i < common; i += 1) {
        walk(a.items[i], b.items[i], joinJsonPointer(pointer, i));
      }
      if (b.items.length > a.items.length) {
        for (let i = a.items.length; i < b.items.length; i += 1) {
          operations.push({
            op: 'add',
            path: joinJsonPointer(pointer, i),
            valueAst: b.items[i],
            rawBefore: null,
            rawAfter: serializeLosslessAst(b.items[i], { indent: 0, expandUnescaped }),
            missedByJsonParse: false,
          });
        }
      } else if (a.items.length > b.items.length) {
        // Emit removals in reverse index order so sequential RFC 6902 application stays index-accurate
        for (let i = a.items.length - 1; i >= b.items.length; i -= 1) {
          operations.push({
            op: 'remove',
            path: joinJsonPointer(pointer, i),
            rawBefore: serializeLosslessAst(a.items[i], { indent: 0, expandUnescaped }),
            rawAfter: null,
            missedByJsonParse: false,
          });
        }
      }
      return;
    }

    let missedByJsonParse = false;
    if (a.type === 'number' && b.type === 'number') {
      const numA = Number(a.raw);
      const numB = Number(b.raw);
      if (Number.isFinite(numA) && Number.isFinite(numB) && numA === numB) {
        missedByJsonParse = true;
      }
    }

    operations.push({
      op: 'replace',
      path: pointer,
      valueAst: b,
      rawBefore: serializeLosslessAst(a, { indent: 0, expandUnescaped }),
      rawAfter: serializeLosslessAst(b, { indent: 0, expandUnescaped }),
      missedByJsonParse,
    });
  }

  walk(leftParsed.ast, rightParsed.ast, '');

  // Render lossless RFC 6902 JSON Patch document (preserving exact int64 raw literals inside `value`)
  const patchLines =
    operations.length === 0
      ? '[]'
      : `[\n${operations
          .map((opItem) => {
            if (opItem.op === 'remove') {
              return `  {\n    "op": "remove",\n    "path": ${JSON.stringify(opItem.path)}\n  }`;
            }
            const valRendered = serializeLosslessAst(opItem.valueAst, { indent: 2, expandUnescaped })
              .split('\n')
              .map((ln, idx) => (idx === 0 ? ln : `    ${ln}`))
              .join('\n');
            return `  {\n    "op": ${JSON.stringify(opItem.op)},\n    "path": ${JSON.stringify(opItem.path)},\n    "value": ${valRendered}\n  }`;
          })
          .join(',\n')}\n]`;

  const counts = {
    total: operations.length,
    add: operations.filter((o) => o.op === 'add').length,
    remove: operations.filter((o) => o.op === 'remove').length,
    replace: operations.filter((o) => o.op === 'replace').length,
    missedByJsonParse: operations.filter((o) => o.missedByJsonParse).length,
  };

  return {
    identical: operations.length === 0,
    counts,
    operations: operations.map(({ valueAst, ...rest }) => rest),
    patchJson: patchLines,
    leftHazards: leftParsed.hazards,
    rightHazards: rightParsed.hazards,
  };
}

/**
 * Deterministic pure-JS UTF-8 Bit-11 (0x0800) Store ZIP writer & verifier (Store method 0 for universal browser/Node parity).
 */
const CRC32_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    tbl[i] = c >>> 0;
  }
  return tbl;
})();

export function crc32Bytes(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export const ZIP_UTF8_FLAG = 0x0800;

function encodeUtf8Bytes(val) {
  if (val instanceof Uint8Array) return val;
  return new TextEncoder().encode(String(val));
}

function writeU16LE(arr, offset, val) {
  arr[offset] = val & 0xff;
  arr[offset + 1] = (val >>> 8) & 0xff;
}

function writeU32LE(arr, offset, val) {
  arr[offset] = val & 0xff;
  arr[offset + 1] = (val >>> 8) & 0xff;
  arr[offset + 2] = (val >>> 16) & 0xff;
  arr[offset + 3] = (val >>> 24) & 0xff;
}

function readU16LE(arr, offset) {
  return arr[offset] | (arr[offset + 1] << 8);
}

function readU32LE(arr, offset) {
  return (arr[offset] | (arr[offset + 1] << 8) | (arr[offset + 2] << 16) | (arr[offset + 3] << 24)) >>> 0;
}

export function buildStoreZip(entries) {
  const localChunks = [];
  const centralChunks = [];
  let offset = 0;
  const dosDate = ((2026 - 1980) << 9) | (11 << 5) | 29;

  for (const entry of entries) {
    const cleanName = String(entry.name).replace(/\\/g, '/').replace(/^\/+/, '');
    const nameBytes = encodeUtf8Bytes(cleanName);
    const dataBytes = encodeUtf8Bytes(entry.data);
    const crc = crc32Bytes(dataBytes);

    const local = new Uint8Array(30 + nameBytes.length + dataBytes.length);
    writeU32LE(local, 0, 0x04034b50);
    writeU16LE(local, 4, 20);
    writeU16LE(local, 6, ZIP_UTF8_FLAG);
    writeU16LE(local, 8, 0);
    writeU16LE(local, 10, 0);
    writeU16LE(local, 12, dosDate);
    writeU32LE(local, 14, crc);
    writeU32LE(local, 18, dataBytes.length);
    writeU32LE(local, 22, dataBytes.length);
    writeU16LE(local, 26, nameBytes.length);
    writeU16LE(local, 28, 0);
    local.set(nameBytes, 30);
    local.set(dataBytes, 30 + nameBytes.length);
    localChunks.push(local);

    const central = new Uint8Array(46 + nameBytes.length);
    writeU32LE(central, 0, 0x02014b50);
    writeU16LE(central, 4, 20);
    writeU16LE(central, 6, 20);
    writeU16LE(central, 8, ZIP_UTF8_FLAG);
    writeU16LE(central, 10, 0);
    writeU16LE(central, 12, 0);
    writeU16LE(central, 14, dosDate);
    writeU32LE(central, 16, crc);
    writeU32LE(central, 20, dataBytes.length);
    writeU32LE(central, 24, dataBytes.length);
    writeU16LE(central, 28, nameBytes.length);
    writeU16LE(central, 30, 0);
    writeU16LE(central, 32, 0);
    writeU16LE(central, 34, 0);
    writeU16LE(central, 36, 0);
    writeU32LE(central, 38, entry.executable ? (0o100755 << 16) >>> 0 : (0o100644 << 16) >>> 0);
    writeU32LE(central, 42, offset);
    central.set(nameBytes, 46);
    centralChunks.push(central);

    offset += local.length;
  }

  const centralSize = centralChunks.reduce((acc, c) => acc + c.length, 0);
  const eocd = new Uint8Array(22);
  writeU32LE(eocd, 0, 0x06054b50);
  writeU16LE(eocd, 4, 0);
  writeU16LE(eocd, 6, 0);
  writeU16LE(eocd, 8, entries.length);
  writeU16LE(eocd, 10, entries.length);
  writeU32LE(eocd, 12, centralSize);
  writeU32LE(eocd, 16, offset);
  writeU16LE(eocd, 20, 0);

  const totalLen = offset + centralSize + 22;
  const out = new Uint8Array(totalLen);
  let ptr = 0;
  for (const c of localChunks) {
    out.set(c, ptr);
    ptr += c.length;
  }
  for (const c of centralChunks) {
    out.set(c, ptr);
    ptr += c.length;
  }
  out.set(eocd, ptr);
  return out;
}

export function parseStoreZip(zipBytes) {
  const buf = zipBytes instanceof Uint8Array ? zipBytes : new Uint8Array(zipBytes);
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i -= 1) {
    if (readU32LE(buf, i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) throw new Error('Invalid ZIP archive: EOCD signature missing');
  const count = readU16LE(buf, eocdOffset + 10);
  let ptr = readU32LE(buf, eocdOffset + 16);
  const decoder = new TextDecoder('utf-8');
  const entries = [];

  for (let i = 0; i < count; i += 1) {
    if (readU32LE(buf, ptr) !== 0x02014b50) {
      throw new Error(`Invalid Central Directory signature at ${ptr}`);
    }
    const centralFlags = readU16LE(buf, ptr + 8);
    const compSize = readU32LE(buf, ptr + 20);
    const uncompSize = readU32LE(buf, ptr + 24);
    const nameLen = readU16LE(buf, ptr + 28);
    const extraLen = readU16LE(buf, ptr + 30);
    const commentLen = readU16LE(buf, ptr + 32);
    const localOffset = readU32LE(buf, ptr + 42);
    const name = decoder.decode(buf.subarray(ptr + 46, ptr + 46 + nameLen));
    const localFlags = readU16LE(buf, localOffset + 6);

    entries.push({
      name,
      compressedBytes: compSize,
      uncompressedBytes: uncompSize,
      utf8Bit11: Boolean((centralFlags & ZIP_UTF8_FLAG) && (localFlags & ZIP_UTF8_FLAG)),
    });
    ptr += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}
