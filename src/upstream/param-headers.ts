import type { Tool } from '@modelcontextprotocol/client';

/**
 * SEP-2243 `Mcp-Param-*` header forwarding for remote `tools/call` requests.
 *
 * The SDK's `Client.callTool()` mirrors `x-mcp-header` tool arguments into
 * `Mcp-Param-{Name}` HTTP headers using its internal `tools/list` cache. Because
 * the hub bypasses both `client.listTools()` and `client.callTool()` in favor
 * of bounded `client.request()` calls, remote upstreams running the 2026-07-28
 * protocol era (such as GitHub's MCP server on go-sdk v1.8+) reject calls with
 * `-32020 header mismatch: missing Mcp-Param-* header`.
 *
 * Attaching the headers in the remote transport's `fetch` wrapper covers both
 * static-header and OAuth upstreams, every `/hub` and per-server route, and
 * same-origin redirects without changing the relay path.
 */

const MCP_PARAM_HEADER_PREFIX = 'Mcp-Param-';
const X_MCP_HEADER_KEY = 'x-mcp-header';
const RFC9110_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const PERMITTED_TYPES = new Set(['string', 'integer', 'boolean']);
const BASE64_SENTINEL_PREFIX = '=?base64?';
const BASE64_SENTINEL_SUFFIX = '?=';

const NON_REACHABLE_KEYWORDS = [
  'items',
  'prefixItems',
  'contains',
  'additionalProperties',
  'unevaluatedProperties',
  'unevaluatedItems',
  'propertyNames',
  'patternProperties',
  'dependentSchemas',
  'oneOf',
  'anyOf',
  'allOf',
  'not',
  'if',
  'then',
  'else',
  '$defs',
  'definitions'
] as const;

const OBJECT_VALUED_KEYWORDS = new Set(['patternProperties', 'dependentSchemas', '$defs', 'definitions']);

export interface XMcpHeaderDeclaration {
  path: string[];
  headerName: string;
  type: 'string' | 'integer' | 'boolean';
}

const declarationCache = new WeakMap<object, XMcpHeaderDeclaration[]>();

/**
 * Scan a tool's `inputSchema` for valid SEP-2243 `x-mcp-header` declarations.
 * Only annotations statically reachable through a chain of `properties` keys
 * with a primitive type (`string`, `integer`, `boolean`) and a unique, valid
 * RFC 9110 token name are kept. If any invalid annotation is found, returns an
 * empty list so the hub never emits malformed headers.
 */
export function scanXMcpHeaderDeclarations(inputSchema: unknown): XMcpHeaderDeclaration[] {
  if (inputSchema === null || typeof inputSchema !== 'object') return [];
  const cached = declarationCache.get(inputSchema);
  if (cached !== undefined) return cached;

  const declarations: XMcpHeaderDeclaration[] = [];
  const seenLower = new Set<string>();
  let invalid = false;

  const visit = (node: unknown, path: string[], reachable: boolean): void => {
    if (invalid || node === null || typeof node !== 'object') return;
    const schema = node as Record<string, unknown>;

    if (X_MCP_HEADER_KEY in schema) {
      if (!reachable || path.length === 0) {
        invalid = true;
        return;
      }
      const raw = schema[X_MCP_HEADER_KEY];
      if (typeof raw !== 'string' || raw.length === 0 || !RFC9110_TOKEN.test(raw)) {
        invalid = true;
        return;
      }
      const type = typeof schema.type === 'string' ? schema.type : undefined;
      if (type === undefined || !PERMITTED_TYPES.has(type)) {
        invalid = true;
        return;
      }
      const lower = raw.toLowerCase();
      if (seenLower.has(lower)) {
        invalid = true;
        return;
      }
      seenLower.add(lower);
      declarations.push({
        path,
        headerName: raw,
        type: type as 'string' | 'integer' | 'boolean'
      });
    }

    const properties = schema.properties;
    if (properties !== null && typeof properties === 'object' && !Array.isArray(properties)) {
      for (const [key, child] of Object.entries(properties as Record<string, unknown>)) {
        visit(child, [...path, key], reachable);
        if (invalid) return;
      }
    }

    for (const keyword of NON_REACHABLE_KEYWORDS) {
      const sub = schema[keyword];
      if (sub === undefined) continue;
      const branches = Array.isArray(sub)
        ? sub
        : sub !== null && typeof sub === 'object' && OBJECT_VALUED_KEYWORDS.has(keyword)
          ? Object.values(sub as Record<string, unknown>)
          : [sub];
      for (const branch of branches) {
        visit(branch, [...path, `<${keyword}>`], false);
        if (invalid) return;
      }
    }
  };

  visit(inputSchema, [], true);
  const result = invalid ? [] : declarations;
  declarationCache.set(inputSchema, result);
  return result;
}

function needsBase64(s: string): boolean {
  if (s.length === 0) return true;
  if (s.startsWith(BASE64_SENTINEL_PREFIX) && s.endsWith(BASE64_SENTINEL_SUFFIX)) return true;
  if (s !== s.trim()) return true;
  for (let i = 0; i < s.length; i++) {
    const code = s.codePointAt(i)!;
    if (code === 9 || (code >= 32 && code <= 126)) continue;
    return true;
  }
  return false;
}

/**
 * Encode a parameter value per SEP-2243: plain printable ASCII without leading
 * or trailing whitespace passes through unchanged; empty strings, non-ASCII /
 * control characters, leading/trailing whitespace, or values already matching
 * the sentinel syntax are wrapped in `=?base64?{utf8-b64}?=`.
 */
export function encodeMcpParamValue(value: string): string {
  if (!needsBase64(value)) return value;
  return `${BASE64_SENTINEL_PREFIX}${Buffer.from(value, 'utf8').toString('base64')}${BASE64_SENTINEL_SUFFIX}`;
}

function valueAtPath(root: Record<string, unknown>, path: string[]): unknown {
  let node: unknown = root;
  for (const key of path) {
    if (node === null || typeof node !== 'object' || Array.isArray(node)) return undefined;
    node = (node as Record<string, unknown>)[key];
  }
  return node;
}

function primitiveToString(value: unknown, expectedType: XMcpHeaderDeclaration['type']): string | undefined {
  if (expectedType === 'string' && typeof value === 'string') return value;
  if (expectedType === 'boolean' && typeof value === 'boolean') return value ? 'true' : 'false';
  if (expectedType === 'integer' && typeof value === 'number' && Number.isInteger(value) && Number.isSafeInteger(value)) {
    return String(value);
  }
  return undefined;
}

/**
 * Build the `Mcp-Param-{Name}` headers for one `tools/call` invocation.
 * Missing or null arguments are omitted per SEP-2243.
 */
export function buildToolParamHeaders(tool: Pick<Tool, 'inputSchema'>, args: Record<string, unknown>): Record<string, string> {
  const declarations = scanXMcpHeaderDeclarations(tool.inputSchema);
  if (declarations.length === 0) return {};

  const out: Record<string, string> = {};
  for (const decl of declarations) {
    const raw = valueAtPath(args, decl.path);
    if (raw === undefined || raw === null) continue;
    const str = primitiveToString(raw, decl.type);
    if (str === undefined) continue;
    out[`${MCP_PARAM_HEADER_PREFIX}${decl.headerName}`] = encodeMcpParamValue(str);
  }
  return out;
}

/**
 * Inspect an outgoing HTTP request body and attach any derived `Mcp-Param-*`
 * headers when it is a JSON-RPC `tools/call` for a known tool. Existing headers
 * are never overwritten.
 */
export function attachMcpParamHeaders(headers: Headers, body: BodyInit | null | undefined, tools: readonly Tool[]): void {
  if (typeof body !== 'string' || tools.length === 0 || !body.includes('"tools/call"')) return;

  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return;
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return;

  const message = parsed as { method?: unknown; params?: unknown };
  if (message.method !== 'tools/call') return;
  if (message.params === null || typeof message.params !== 'object' || Array.isArray(message.params)) return;

  const params = message.params as { name?: unknown; arguments?: unknown };
  if (typeof params.name !== 'string') return;
  if (params.arguments === null || typeof params.arguments !== 'object' || Array.isArray(params.arguments)) return;

  const tool = tools.find(t => t.name === params.name);
  if (!tool) return;

  const paramHeaders = buildToolParamHeaders(tool, params.arguments as Record<string, unknown>);
  for (const [name, value] of Object.entries(paramHeaders)) {
    if (!headers.has(name)) headers.set(name, value);
  }
}

/**
 * Wrap a `fetch` function so outgoing `POST` requests carrying a JSON-RPC
 * `tools/call` get `Mcp-Param-*` headers derived from the server's cached tools.
 */
export function withMcpParamHeaders(fetchImpl: typeof fetch, getTools: () => readonly Tool[]): typeof fetch {
  return (input, init) => {
    const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();
    if (method !== 'POST') return fetchImpl(input, init);
    const merged = new Headers(init?.headers);
    attachMcpParamHeaders(merged, init?.body, getTools());
    return fetchImpl(input, { ...init, headers: merged });
  };
}
