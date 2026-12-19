import type { ManagedServer, ServerState } from './supervisor.js';
import { locksTool } from './unlock/policy.js';
import { MAX_CHILD_DESCRIPTION_CHARS, MAX_CHILD_TITLE_CHARS, childText } from './child-text.js';

export type SearchMatchSource = 'tool' | 'server' | 'description' | 'schema';

export interface HubToolSearchResult {
  server: string;
  tool: string;
  description: string;
  status: ServerState;
  locked?: true;
  matchedIn: SearchMatchSource[];
  matchedFields?: string[];
  hasOutputSchema?: true;
  annotations?: unknown;
}

export interface UnindexedServerMatch {
  name: string;
  status: ServerState;
  description: string;
  statusReason?: string;
}

export interface HubToolSearchResponse {
  query: string;
  total: number;
  offset: number;
  limit: number;
  hasMore: boolean;
  nextOffset?: number;
  matchMode?: 'partial';
  results: HubToolSearchResult[];
  unindexedServers?: UnindexedServerMatch[];
}

export interface HubToolSearchOptions {
  query: string;
  server?: string;
  limit?: number;
  offset?: number;
  includeSleeping?: boolean;
}

const DEFAULT_LIMIT = 15;
const MAX_LIMIT = 50;
const MAX_SCHEMA_DEPTH = 6;
const MAX_MATCHED_FIELDS = 8;

export function normalizeText(text: string): string {
  return text
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase();
}

export function tokenize(text: string): string[] {
  const normalized = normalizeText(text);
  const parts = normalized.split(/[\s_\-./:,;!?()[\]{}"']+/).filter(Boolean);
  return [...new Set(parts)];
}

export function serverDisplayDescription(server: ManagedServer): string {
  const custom = server.config.description;
  const upstream = (server.serverInfo as { title?: string } | undefined)?.title ?? server.serverInfo?.name;
  return childText(custom ?? upstream, MAX_CHILD_TITLE_CHARS);
}

export function serverStatusReason(server: ManagedServer): string | undefined {
  if (server.state === 'unauthorized') return 'upstream login required';
  if (server.state === 'down' && server.lastError) return childText(server.lastError, 120);
  if (server.state === 'sleeping' && server.lastError) return childText(server.lastError, 120);
  return undefined;
}

export function toolOneLineDescription(
  description: string | undefined,
  annotations: unknown
): string {
  if (description) {
    const line = childText(description, MAX_CHILD_DESCRIPTION_CHARS).split('\n', 1)[0].trim();
    if (line.length > 0) {
      return line.length > 120 ? `${line.slice(0, 117)}...` : line;
    }
  }
  const title =
    annotations && typeof annotations === 'object' && typeof (annotations as { title?: unknown }).title === 'string'
      ? (annotations as { title: string }).title
      : undefined;
  if (title) {
    const clean = childText(title, MAX_CHILD_TITLE_CHARS).trim();
    return clean.length > 120 ? `${clean.slice(0, 117)}...` : clean;
  }
  return '';
}

interface SchemaEntry {
  field: string;
  text: string;
}

/**
 * Flattens a JSON Schema into searchable field/text pairs so `search_tools`
 * can match parameter names, descriptions and enum values silently without
 * ever dumping the raw JSON Schema into the response.
 */
function extractSchemaEntries(schema: unknown, prefix = '', depth = 0, seen = new Set<unknown>()): SchemaEntry[] {
  if (!schema || typeof schema !== 'object' || depth > MAX_SCHEMA_DEPTH || seen.has(schema)) {
    return [];
  }
  seen.add(schema);
  const obj = schema as Record<string, unknown>;
  const entries: SchemaEntry[] = [];

  if (obj.properties && typeof obj.properties === 'object' && !Array.isArray(obj.properties)) {
    for (const [key, propSchema] of Object.entries(obj.properties as Record<string, unknown>)) {
      const fieldPath = prefix ? `${prefix}.${key}` : key;
      const parts: string[] = [key];
      if (propSchema && typeof propSchema === 'object' && !Array.isArray(propSchema)) {
        const p = propSchema as Record<string, unknown>;
        if (typeof p.description === 'string') parts.push(p.description);
        if (typeof p.title === 'string') parts.push(p.title);
        if (Array.isArray(p.enum)) {
          for (const val of p.enum) {
            if (typeof val === 'string' || typeof val === 'number') parts.push(String(val));
          }
        }
        if (typeof p.const === 'string' || typeof p.const === 'number') parts.push(String(p.const));
        entries.push({ field: fieldPath, text: normalizeText(parts.join(' ')) });
        entries.push(...extractSchemaEntries(p, fieldPath, depth + 1, seen));
      } else {
        entries.push({ field: fieldPath, text: normalizeText(parts.join(' ')) });
      }
    }
  }

  if (obj.items && typeof obj.items === 'object') {
    entries.push(...extractSchemaEntries(obj.items, prefix ? `${prefix}[]` : '[]', depth + 1, seen));
  }

  for (const combiner of ['anyOf', 'oneOf', 'allOf'] as const) {
    const branches = obj[combiner];
    if (Array.isArray(branches)) {
      for (const branch of branches) {
        entries.push(...extractSchemaEntries(branch, prefix, depth + 1, seen));
      }
    }
  }

  return entries;
}

interface ScoredCandidate {
  score: number;
  matchedTokenCount: number;
  result: HubToolSearchResult;
}

export function searchHubTools(
  servers: Iterable<ManagedServer>,
  options: HubToolSearchOptions
): HubToolSearchResponse {
  const limit = Math.min(Math.max(Math.trunc(options.limit ?? DEFAULT_LIMIT), 1), MAX_LIMIT);
  const offset = Math.max(Math.trunc(options.offset ?? 0), 0);
  const includeSleeping = options.includeSleeping ?? true;
  const queryNorm = normalizeText(options.query.trim());
  const tokens = tokenize(options.query);

  if (tokens.length === 0) {
    return {
      query: options.query,
      total: 0,
      offset,
      limit,
      hasMore: false,
      results: []
    };
  }

  const allCandidates: ScoredCandidate[] = [];
  const unindexedServers: UnindexedServerMatch[] = [];

  for (const server of servers) {
    if (!server.config.hub) continue;
    if (options.server && server.name !== options.server) continue;
    if (!includeSleeping && server.state === 'sleeping') continue;

    const serverDesc = serverDisplayDescription(server);
    const serverNameNorm = normalizeText(server.name);
    const serverDescNorm = normalizeText(serverDesc);
    const serverInstructionsNorm = normalizeText(server.config.instructions ?? '');
    const serverTagsNorm = normalizeText((server.config.tags ?? []).join(' '));
    const serverBlob = `${serverNameNorm} ${serverDescNorm} ${serverInstructionsNorm} ${serverTagsNorm}`.trim();

    if (server.tools.length === 0) {
      const serverMatchesAll = tokens.every(t => serverBlob.includes(t));
      const serverMatchesAny = tokens.some(t => serverBlob.includes(t));
      if (serverMatchesAll || (serverMatchesAny && options.server)) {
        const reason = serverStatusReason(server);
        unindexedServers.push({
          name: server.name,
          status: server.state,
          description: serverDesc,
          ...(reason ? { statusReason: reason } : {})
        });
      }
      continue;
    }

    for (const tool of server.tools) {
      const toolNameNorm = normalizeText(tool.name);
      const toolNameSpaced = normalizeText(tool.name.replace(/[_\-.]+/g, ' '));
      const descNorm = normalizeText(tool.description ?? '');
      const titleNorm = normalizeText(
        tool.annotations && typeof tool.annotations === 'object' && typeof (tool.annotations as { title?: unknown }).title === 'string'
          ? (tool.annotations as { title: string }).title
          : ''
      );
      const firstLineNorm = descNorm.split('\n', 1)[0] ?? '';
      const schemaEntries = extractSchemaEntries(tool.inputSchema);

      let score = 0;
      const matchedTokens = new Set<string>();
      const sources = new Set<SearchMatchSource>();
      const matchedFields = new Set<string>();

      // Bonus for exact full-query matches on the tool name.
      if (toolNameNorm === queryNorm || toolNameSpaced === queryNorm) {
        score += 15;
      } else if (toolNameNorm.startsWith(queryNorm) || toolNameSpaced.startsWith(queryNorm)) {
        score += 8;
      }

      for (const token of tokens) {
        let tokenMatched = false;

        if (toolNameNorm === token) {
          score += 10;
          sources.add('tool');
          tokenMatched = true;
        } else if (toolNameSpaced.split(' ').some(part => part.startsWith(token))) {
          score += 7;
          sources.add('tool');
          tokenMatched = true;
        } else if (toolNameNorm.includes(token)) {
          score += 5;
          sources.add('tool');
          tokenMatched = true;
        }

        if (
          serverNameNorm.includes(token) ||
          serverDescNorm.includes(token) ||
          serverInstructionsNorm.includes(token) ||
          serverTagsNorm.includes(token)
        ) {
          score += 4;
          sources.add('server');
          tokenMatched = true;
        }

        if (firstLineNorm.includes(token)) {
          score += 3;
          sources.add('description');
          tokenMatched = true;
        } else if (titleNorm.includes(token)) {
          score += 2.5;
          sources.add('description');
          tokenMatched = true;
        } else if (descNorm.includes(token)) {
          score += 2;
          sources.add('description');
          tokenMatched = true;
        }

        let schemaHit = false;
        for (const entry of schemaEntries) {
          if (entry.text.includes(token)) {
            schemaHit = true;
            if (matchedFields.size < MAX_MATCHED_FIELDS) {
              matchedFields.add(entry.field);
            }
          }
        }
        if (schemaHit) {
          score += 1;
          sources.add('schema');
          tokenMatched = true;
        }

        if (tokenMatched) matchedTokens.add(token);
      }

      if (matchedTokens.size === 0) continue;

      const isLocked = server.config.unlock ? locksTool(server.config.unlock, tool.name) : false;

      const result: HubToolSearchResult = {
        server: server.name,
        tool: tool.name,
        description: toolOneLineDescription(tool.description, tool.annotations),
        status: server.state,
        ...(isLocked ? { locked: true as const } : {}),
        matchedIn: [...sources],
        ...(matchedFields.size > 0 ? { matchedFields: [...matchedFields] } : {}),
        ...(tool.outputSchema === undefined ? {} : { hasOutputSchema: true as const }),
        ...(tool.annotations === undefined ? {} : { annotations: tool.annotations })
      };

      allCandidates.push({
        score,
        matchedTokenCount: matchedTokens.size,
        result
      });
    }
  }

  let filtered = allCandidates.filter(c => c.matchedTokenCount === tokens.length);
  let matchMode: 'partial' | undefined;
  if (filtered.length === 0 && tokens.length > 1) {
    filtered = allCandidates;
    matchMode = 'partial';
  }

  filtered.sort((a, b) => {
    if (b.matchedTokenCount !== a.matchedTokenCount) return b.matchedTokenCount - a.matchedTokenCount;
    if (b.score !== a.score) return b.score - a.score;
    const serverCmp = a.result.server.localeCompare(b.result.server);
    if (serverCmp !== 0) return serverCmp;
    return a.result.tool.localeCompare(b.result.tool);
  });

  const total = filtered.length;
  const page = filtered.slice(offset, offset + limit).map(c => c.result);
  const hasMore = offset + page.length < total;

  return {
    query: options.query,
    total,
    offset,
    limit,
    hasMore,
    ...(hasMore ? { nextOffset: offset + page.length } : {}),
    ...(matchMode ? { matchMode } : {}),
    results: page,
    ...(unindexedServers.length > 0 ? { unindexedServers } : {})
  };
}
