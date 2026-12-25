import { McpServer, CLIENT_CAPABILITIES_META_KEY } from '@modelcontextprotocol/server';
import type { CallToolResult, ClientCapabilities, InputRequiredResult } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { ManagedServer, ServerState, Supervisor } from './supervisor.js';
import { VERSION } from './version.js';
import { forwardToolCall } from './forward.js';
import { isReadOnlyTool, loggableToolName, toolAllowed } from './tool-filter.js';
import { booleanEnv } from './mcp-limits.js';
import { REFUSAL_REASON, decidePassthrough } from './elicitation.js';
import { REVISION, unknownToLockedServer, type Era } from './proxy.js';
import { callerOf } from './unlock/gate.js';
import type { UnlockGate } from './unlock/gate.js';
import { locksTool, locksWholeServer } from './unlock/policy.js';
import { MAX_CHILD_DESCRIPTION_CHARS, MAX_CHILD_ERROR_CHARS, childText } from './child-text.js';
import { searchHubTools, serverDisplayDescription, serverStatusReason, toolOneLineDescription } from './hub-search.js';
import type { ArtifactStore } from './artifacts.js';
import type { HubToolDescriptions } from './config.js';
import { registerImageViewerApp } from './mcp-apps.js';

/**
 * A meta-tool answer, in both channels at once.
 *
 * `structuredContent` is the machine-readable half and the reason the tools
 * declare an `outputSchema` at all; the text block stays because the SDK does
 * NOT synthesize one for an object-shaped value, and a client that only reads
 * `content` would otherwise get an empty answer. Both carry the same object —
 * the specification's rule is that the two are the same information in two
 * presentations, and the cheapest way to keep that true is to serialise the one
 * value twice rather than to build two.
 */
function structured(value: Record<string, unknown>): CallToolResult {
  return {
    content: [{ type: 'text', text: JSON.stringify(value, null, 2) }],
    structuredContent: value
  };
}

/**
 * Every value `ServerState` has, as a schema.
 *
 * Written as a `Record` keyed by the type rather than as a bare list on
 * purpose: a state added to the supervisor and forgotten here would make this
 * schema refuse a perfectly correct answer, and the SDK turns a refused answer
 * into an error result. Keyed this way the omission is a compile error instead.
 */
const SERVER_STATES: Record<ServerState, true> = {
  starting: true,
  up: true,
  down: true,
  stopped: true,
  sleeping: true,
  unauthorized: true
};

const serverStatus = z
  .enum(Object.keys(SERVER_STATES) as [ServerState, ...ServerState[]])
  .describe('What the hub is currently doing with this server.');

/**
 * A JSON Schema, or a child's annotations: an object whose contents are not
 * ours to describe.
 *
 * `looseObject` and not a stricter shape, because both are somebody else's
 * document. Note that this stays right even under SEP-2106, which lets an
 * `outputSchema` describe a non-object *instance*: the schema itself is still
 * a JSON object — `{"type": "array", …}` — so it is the instance root that got
 * freer, not the document.
 *
 * The `meta` is not decoration. Left to itself zod writes "accepts anything" as
 * `"additionalProperties": {}` — an empty schema, which is legal and means
 * exactly the same as `true`, but is the spelling some MCP clients refuse or
 * mishandle. `meta` is merged into the emitted JSON Schema and nothing else, so
 * the wire says `true` while the runtime stays as permissive as it has to be.
 */
const foreignDocument = z.looseObject({}).meta({ additionalProperties: true });

const DEFAULT_LIST_SERVER_STATUSES: ServerState[] = ['up', 'starting', 'sleeping'];

const omittedServersOutput = z
  .object({
    starting: z.number().int().optional(),
    up: z.number().int().optional(),
    down: z.number().int().optional(),
    stopped: z.number().int().optional(),
    sleeping: z.number().int().optional(),
    unauthorized: z.number().int().optional(),
    locked: z.number().int().optional(),
    hidden: z.number().int().optional()
  })
  .describe('Counts of servers excluded by active filters; absent when nothing was omitted.');

const listServersOutput = z.object({
  instructions: z
    .string()
    .optional()
    .describe('Operator instructions and conventions for working with this hub and its servers.'),
  servers: z.array(
    z.object({
      name: z.string().describe('Name to pass to the other tools.'),
      description: z.string().describe("Configured custom description if set, otherwise the child's own title/name."),
      instructions: z.string().optional().describe('Operator usage instructions for this server, if configured.'),
      status: serverStatus,
      statusReason: z.string().optional().describe('Short reason when a server is down, unauthorized, or failed to wake.'),
      toolCount: z.number().int().describe('Tools this server offers through the hub, after its filter.'),
      hidden: z
        .literal(true)
        .optional()
        .describe('Present only for a server whose tools are served by its own endpoint alone.'),
      locked: z.boolean().optional().describe('Present for a server with locked tools: whether they are locked for you right now.'),
      lockedToolCount: z.number().int().optional().describe('Number of locked tool patterns when only part of the server is locked.'),
      unlockedUntil: z.string().optional().describe('When your unlock ends, if you hold one (ISO 8601).')
    })
  ),
  omitted: omittedServersOutput.optional()
});

const unlockStatusOutput = z.object({
  server: z.string(),
  status: z.enum(['unlocked', 'pending', 'denied']).describe('unlocked: you may call its tools; pending: give the user the url; denied: do not ask again yet.'),
  url: z.string().optional().describe('The page the user opens to unlock; never open it yourself.'),
  code: z.string().optional().describe('The matching code the page shows.'),
  expiresAt: z.string().optional().describe('When the link stops working (ISO 8601).'),
  unlockedUntil: z.string().optional().describe('When the unlock ends (ISO 8601).'),
  message: z.string()
});

const lockServerOutput = z.object({ server: z.string(), locked: z.literal(true), ended: z.number().int().describe('How many of your unlocks were ended.') });

const listToolsOutput = z.object({
  server: z.string(),
  instructions: z.string().optional().describe('Operator usage instructions for this server, if configured.'),
  total: z.number().int().optional(),
  offset: z.number().int().optional(),
  limit: z.number().int().optional(),
  hasMore: z.boolean().optional(),
  nextOffset: z.number().int().optional(),
  tools: z.array(
    z.object({
      name: z.string(),
      description: z.string().describe('First line only, capped at 120 characters.'),
      locked: z.literal(true).optional().describe('Present when this tool matches the server unlock policy.'),
      annotations: foreignDocument.optional().describe("The child's own annotations, verbatim; absent if it declared none."),
      hasOutputSchema: z
        .literal(true)
        .optional()
        .describe('Present when the tool declares an output schema, which get_tool_schema returns.')
    })
  )
});

const searchToolsOutput = z.object({
  query: z.string(),
  total: z.number().int(),
  offset: z.number().int(),
  limit: z.number().int(),
  hasMore: z.boolean(),
  nextOffset: z.number().int().optional(),
  matchMode: z.literal('partial').optional().describe('Present when no tool matched every token and results fell back to partial OR matching.'),
  results: z.array(
    z.object({
      server: z.string(),
      tool: z.string(),
      description: z.string().describe('One-line summary, capped at 120 characters.'),
      status: serverStatus,
      locked: z.literal(true).optional(),
      matchedIn: z.array(z.enum(['tool', 'server', 'description', 'schema'])),
      matchedFields: z.array(z.string()).optional().describe('Input schema field names that matched, when matchedIn includes schema.'),
      hasOutputSchema: z.literal(true).optional(),
      annotations: foreignDocument.optional()
    })
  ),
  unindexedServers: z
    .array(
      z.object({
        name: z.string(),
        status: serverStatus,
        description: z.string(),
        statusReason: z.string().optional()
      })
    )
    .optional()
});

const singleToolSchema = z.object({
  server: z.string(),
  name: z.string(),
  description: z.string().describe('The full description, untruncated.'),
  inputSchema: foreignDocument.describe('JSON Schema for the arguments of call_tool.'),
  outputSchema: foreignDocument
    .optional()
    .describe('JSON Schema the structuredContent of a call conforms to; absent if the tool declares none.'),
  annotations: foreignDocument.optional()
});

const getToolSchemaOutput = z.union([
  singleToolSchema,
  z.object({
    server: z.string(),
    schemas: z.array(singleToolSchema),
    missing: z.array(z.string()).optional()
  })
]);

const describeConnectionOutput = z.object({
  era: z.enum(['modern', 'legacy']).describe('Which protocol era this very call arrived on.'),
  revision: z.string().describe('The revision string that era puts on the wire.'),
  hubVersion: z.string(),
  caller: z.object({
    declaresElicitation: z
      .boolean()
      .describe('Whether this request carried an elicitation capability. Only the 2026 era can carry one at all.')
  }),
  elicitation: z.object({
    wouldForward: z
      .boolean()
      .optional()
      .describe('Whether a question from the named server would reach you. Absent when no server was named and the answer depends on one.'),
    reason: z.string().optional().describe('Why not, or what the answer still depends on. Absent when a question would be carried.'),
    server: z.string().optional().describe('The server this answer was computed for, if one was named.')
  })
});

const wakeServerOutput = z.object({ name: z.string(), status: serverStatus, toolCount: z.number().int() });

const sleepServerOutput = z.object({ name: z.string(), status: serverStatus });

const sleepOutput = z.object({
  requestedSeconds: z.number(),
  elapsedMs: z.number().int(),
  startedAt: z.string(),
  endedAt: z.string()
});

function toolError(message: string): CallToolResult {
  return { content: [{ type: 'text', text: message }], isError: true };
}

/** A child's failure, as the hub's own error sentence may quote it. */
function reason(error: unknown): string {
  return childText(error instanceof Error ? error.message : String(error), MAX_CHILD_ERROR_CHARS);
}

/**
 * The four hints the three reading meta-tools carry.
 *
 * Written out rather than left to the defaults, because the defaults are not
 * neutral: the specification gives `destructiveHint` and `openWorldHint` a
 * default of **true**, so a tool that says nothing announces itself as a
 * destructive tool in an open world. `list_servers`, `list_tools` and
 * `get_tool_schema` only read the hub's own snapshot, and they said nothing.
 *
 * `openWorldHint: false` is right even though the *children* reach all sorts of
 * places: these three do not call them. `call_tool` does, and says so.
 */
const READS = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false } as const;

/**
 * A lifecycle switch: it changes nothing a person put there, and doing it twice
 * leaves the same world.
 */
const LIFECYCLE = { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false } as const;

/**
 * The child's own annotations, passed on verbatim.
 *
 * Verbatim, and not condensed into a kind/asks pair, because a summary would be
 * a statement *by the hub* about the child's claim. The specification is blunt
 * about what these are worth — "clients MUST consider tool annotations to be
 * untrusted unless they come from trusted servers" — and the hub is in no
 * position to vouch for a child it merely forwards to. It says what it was
 * told, and hub-tools.md says whose word it is.
 *
 * Omitted entirely when the child declared none. An empty object here would
 * read as "all four defaults", which is a claim the child did not make.
 */
const passThrough = (tool: { annotations?: unknown }): { annotations?: unknown } =>
  tool.annotations === undefined ? {} : { annotations: tool.annotations };

/**
 * The /hub aggregate: one connector exposing every hub-enabled server through
 * six meta-tools, so a client's context holds 6 tool schemas instead of 9×N.
 */

/**
 * Refuses a tool the server's allowTools/denyTools filter removed.
 *
 * The message is verbatim what get_tool_schema already answers for a tool that
 * genuinely does not exist, so a filtered tool is indistinguishable from an
 * absent one — /hub tokens go to third-party connectors, and a refusal that
 * enumerated what was hidden would be a disclosure. The operator's signal goes
 * to the hub log instead.
 */
const requireAllowedTool = (managed: ManagedServer, tool: string, server: string): CallToolResult | undefined => {
  if (toolAllowed(managed.config, tool)) return undefined;
  console.warn(`[${managed.name}] refused "${loggableToolName(tool)}": not permitted by allowTools/denyTools`);
  return toolError(`Unknown tool "${tool}" on server "${server}". Use list_tools to see available tools.`);
};

/**
 * `hub: false` hides a server's TOOLS from the aggregate — those are meant
 * to be used through the server's own endpoint. Its lifecycle is a different
 * matter: wake_server/sleep_server manage hidden servers too, so the error
 * points at the right door instead of pretending the server does not exist
 * (/health names every server to the same token anyway).
 */
const requireExposed = (managed: ManagedServer): CallToolResult | undefined => {
  if (managed.config.hub) return undefined;
  return toolError(`Server "${managed.name}" is not exposed through /hub — connect to its own endpoint /${managed.name}/mcp instead.`);
};

/**
 * Asking about an on-demand server's tools is the strongest hint that a
 * call follows, so a sleeping server is pre-warmed in the background while
 * the cached snapshot answers. Only a server with nothing cached yet (first
 * ever run) blocks on the start — there is nothing truthful to answer from.
 * Always-running servers pass through untouched.
 */
const prepare = async (managed: ManagedServer, warm = true): Promise<CallToolResult | undefined> => {
  if (!managed.onDemand) return undefined;
  if (!managed.hasSnapshot) {
    try {
      await managed.wake();
    } catch (error) {
      return toolError(`Server "${managed.name}" failed to start: ${reason(error)}`);
    }
  } else if (managed.state === 'sleeping' && warm) {
    void managed.wake().catch(() => {});
  }
  return undefined;
};

/**
 * The aggregate, built for the era it will serve.
 *
 * `era` is not decoration: both entry points already construct one instance per
 * era — `createMcpHandler` per request, `serveStdio` per connection — and the
 * SDK hands the era to the factory precisely so a server can vary by it. The
 * only thing that varies here is `describe_connection`, which would otherwise
 * have to guess the one fact it exists to report.
 */
export function buildHubServer(
  supervisor: Supervisor,
  secret: string,
  era: Era,
  gate?: UnlockGate,
  artifacts?: ArtifactStore,
  instructions?: string,
  toolDescriptions?: HubToolDescriptions
): McpServer {
  const hub = new McpServer({ name: 'mcp-hub', version: VERSION }, instructions ? { instructions } : undefined);
  const descFor = (name: string, fallback: string): string => toolDescriptions?.[name] ?? fallback;
  // Without a gate (stdio) nothing can unlock, so a whole-locked server stays shut.
  const shutFor = (managed: ManagedServer, ctx: Parameters<typeof callerOf>[0]): boolean =>
    locksWholeServer(managed.config.unlock) && !(gate?.openForEverything(managed, callerOf(ctx)) ?? false);
  const lockStatus = (managed: ManagedServer, ctx: Parameters<typeof callerOf>[0]) => {
    const policy = managed.config.unlock;
    if (!policy) return {};
    const window = gate?.windowFor(managed.name, callerOf(ctx));
    return {
      locked: window === undefined,
      ...(locksWholeServer(policy) ? {} : { lockedToolCount: policy.tools.length }),
      ...(window ? { unlockedUntil: new Date(window.expiresAt).toISOString() } : {})
    };
  };

  const findServer = (name: string) => supervisor.get(name);

  hub.registerTool(
    'list_servers',
    {
      title: 'List MCP servers',
      description: descFor(
        'list_servers',
        'List all MCP servers available through this hub, with their status. Call this first to see what is available. ' +
          'Servers marked "hidden" serve their tools only via their own endpoint, but wake_server/sleep_server still manage them.'
      ),
      inputSchema: z.object({
        status: z
          .array(serverStatus)
          .optional()
          .describe('Filter by lifecycle state (defaults to ["up", "starting", "sleeping"]).'),
        includeLocked: z
          .boolean()
          .optional()
          .describe('Include whole-locked servers (default false). Partially locked servers remain visible.'),
        includeHidden: z
          .boolean()
          .optional()
          .describe('Include hidden servers served only via their own endpoint (default false).')
      }),
      outputSchema: listServersOutput,
      annotations: READS
    },
    async ({ status, includeLocked = false, includeHidden = false }, ctx) => {
      const allowedStatuses = new Set<ServerState>(status ?? DEFAULT_LIST_SERVER_STATUSES);
      const servers = [];
      const omitted: Partial<Record<ServerState | 'locked' | 'hidden', number>> = {};

      for (const s of supervisor.servers.values()) {
        const isHidden = !s.config.hub;
        const isWholeLocked = shutFor(s, ctx);
        const statusAllowed = allowedStatuses.has(s.state);

        if (isHidden && !includeHidden) {
          omitted.hidden = (omitted.hidden ?? 0) + 1;
          continue;
        }
        if (isWholeLocked && !includeLocked) {
          omitted.locked = (omitted.locked ?? 0) + 1;
          continue;
        }
        if (!statusAllowed) {
          omitted[s.state] = (omitted[s.state] ?? 0) + 1;
          continue;
        }

        const reasonText = serverStatusReason(s);
        servers.push({
          name: s.name,
          description: serverDisplayDescription(s),
          ...(s.config.instructions ? { instructions: s.config.instructions } : {}),
          status: s.state,
          ...(reasonText ? { statusReason: reasonText } : {}),
          toolCount: s.tools.length,
          ...(isHidden ? { hidden: true as const } : {}),
          ...lockStatus(s, ctx)
        });
      }

      const hasOmitted = Object.keys(omitted).length > 0;
      return structured({
        ...(instructions ? { instructions } : {}),
        servers,
        ...(hasOmitted ? { omitted } : {})
      });
    }
  );

  hub.registerTool(
    'search_tools',
    {
      title: 'Search tools across servers',
      description: descFor(
        'search_tools',
        'Search tools across all exposed servers by server name/description/instructions/tags, tool name, tool description, and input schema fields (silently, without returning full schemas). ' +
          'Returns compact paginated results. Prefer this over list_tools for large servers or when you do not know which server holds an action.'
      ),
      inputSchema: z.object({
        query: z.string().min(1).describe('Keywords to search for (e.g. "create invoice" or "account_id").'),
        server: z.string().optional().describe('Optional server name to narrow the search.'),
        limit: z.number().int().min(1).max(50).optional().describe('Max results per page (default 15, max 50).'),
        offset: z.number().int().min(0).optional().describe('Pagination offset (default 0).'),
        includeSleeping: z.boolean().optional().describe('Include cached tools from sleeping servers (default true).')
      }),
      outputSchema: searchToolsOutput,
      annotations: READS
    },
    async args => {
      if (args.server !== undefined) {
        const managed = findServer(args.server);
        if (!managed) return toolError(`Unknown server "${args.server}". Use list_servers to see available servers.`);
        const hidden = requireExposed(managed);
        if (hidden) return hidden;
      }
      const response = searchHubTools(supervisor.servers.values(), args);
      return structured(response as unknown as Record<string, unknown>);
    }
  );

  hub.registerTool(
    'list_tools',
    {
      title: 'List tools of a server',
      description: descFor('list_tools', 'List the tools of one MCP server with one-line descriptions and optional pagination. Use search_tools for large servers and get_tool_schema before calling a tool.'),
      inputSchema: z.object({
        server: z.string().describe('Server name from list_servers'),
        limit: z.number().int().min(1).max(100).optional().describe('Optional max tools to return.'),
        offset: z.number().int().min(0).optional().describe('Optional pagination offset (default 0).')
      }),
      outputSchema: listToolsOutput,
      annotations: READS
    },
    async ({ server, limit, offset }, ctx) => {
      const managed = findServer(server);
      if (!managed) return toolError(`Unknown server "${server}". Use list_servers to see available servers.`);
      const hidden = requireExposed(managed);
      if (hidden) return hidden;
      if (!managed.onDemand && managed.state !== 'up') return toolError(`Server "${server}" is ${managed.state}.`);
      const failed = await prepare(managed, !shutFor(managed, ctx));
      if (failed) return failed;
      const total = managed.tools.length;
      const start = Math.max(offset ?? 0, 0);
      const slice = limit !== undefined ? managed.tools.slice(start, start + limit) : managed.tools.slice(start);
      const hasMore = start + slice.length < total;
      const paginated = limit !== undefined || start > 0;
      return structured({
        server: managed.name,
        ...(managed.config.instructions ? { instructions: managed.config.instructions } : {}),
        ...(paginated ? { total, offset: start, limit: limit ?? slice.length, hasMore, ...(hasMore ? { nextOffset: start + slice.length } : {}) } : {}),
        tools: slice.map(t => ({
          name: t.name,
          description: toolOneLineDescription(t.description, t.annotations),
          ...(managed.config.unlock && locksTool(managed.config.unlock, t.name) ? { locked: true as const } : {}),
          ...passThrough(t),
          ...(t.outputSchema === undefined ? {} : { hasOutputSchema: true as const })
        }))
      });
    }
  );

  hub.registerTool(
    'get_tool_schema',
    {
      title: 'Get the full schema of one or more tools',
      description: descFor('get_tool_schema', 'Get the full description and JSON input schema of one tool (or a batch via "tools"), needed to construct arguments for call_tool.'),
      inputSchema: z.object({
        server: z.string().describe('Server name from list_servers'),
        tool: z.string().optional().describe('Single tool name from list_tools or search_tools'),
        tools: z.array(z.string()).min(1).max(20).optional().describe('Multiple tool names to fetch in one call')
      }),
      outputSchema: getToolSchemaOutput,
      annotations: READS
    },
    async ({ server, tool, tools }, ctx) => {
      const requested = [...new Set([...(tool ? [tool] : []), ...(tools ?? [])])];
      if (requested.length === 0) return toolError('Provide "tool" or "tools".');
      const isBatch = tools !== undefined;
      const managed = findServer(server);
      if (!managed) return toolError(`Unknown server "${server}". Use list_servers to see available servers.`);
      const hidden = requireExposed(managed);
      if (hidden) return hidden;
      // Before prepare(): avoid waking a sleeping server for forbidden names.
      if (!isBatch) {
        const filtered = requireAllowedTool(managed, requested[0], server);
        if (filtered) return filtered;
      }
      const allowedNames = isBatch
        ? requested.filter(name => {
            if (toolAllowed(managed.config, name)) return true;
            console.warn(`[${managed.name}] refused "${loggableToolName(name)}": not permitted by allowTools/denyTools`);
            return false;
          })
        : requested;
      if (allowedNames.length === 0) {
        return toolError(`Unknown tool(s) on server "${server}". Use list_tools to see available tools.`);
      }
      const failed = await prepare(managed, !shutFor(managed, ctx));
      if (failed) return failed;
      const serialize = (found: (typeof managed.tools)[number]) => ({
        server: managed.name,
        name: found.name,
        description: childText(found.description, MAX_CHILD_DESCRIPTION_CHARS),
        inputSchema: found.inputSchema,
        ...(found.outputSchema === undefined ? {} : { outputSchema: found.outputSchema }),
        ...passThrough(found)
      });
      if (!isBatch) {
        const found = managed.tools.find(t => t.name === requested[0]);
        if (!found) return toolError(`Unknown tool "${requested[0]}" on server "${server}". Use list_tools to see available tools.`);
        return structured(serialize(found));
      }
      const schemas: ReturnType<typeof serialize>[] = [];
      const missing: string[] = [];
      for (const name of requested) {
        if (!allowedNames.includes(name)) {
          missing.push(name);
          continue;
        }
        const found = managed.tools.find(t => t.name === name);
        if (!found) missing.push(name);
        else schemas.push(serialize(found));
      }
      return structured({
        server: managed.name,
        schemas,
        ...(missing.length > 0 ? { missing } : {})
      });
    }
  );

  const callToolInputSchema = z.object({
    server: z.string().describe('Server name from list_servers'),
    tool: z.string().describe('Tool name from list_tools'),
    // `meta` for the same reason as `foreignDocument`: say `true` on the
    // wire rather than the empty schema zod would write by itself.
    arguments: z
      .record(z.string(), z.unknown())
      .meta({ additionalProperties: true })
      .optional()
      .describe('Tool arguments matching its input schema')
  });

  const executeHubToolCall = async (
    { server, tool, arguments: args }: { server: string; tool: string; arguments?: Record<string, unknown> },
    ctx: Parameters<typeof forwardToolCall>[0]['ctx'],
    readOnlyOnly: boolean
  ): Promise<CallToolResult | InputRequiredResult> => {
    const managed = findServer(server);
    if (!managed) return toolError(`Unknown server "${server}". Use list_servers to see available servers.`);
    const hidden = requireExposed(managed);
    if (hidden) return hidden;
    // Before the wake: hiding is not a boundary here, because the hub
    // forwards by name. Refusing first also means a forbidden name cannot
    // start a sleeping server.
    const filtered = requireAllowedTool(managed, tool, server);
    if (filtered) return filtered;
    if (unknownToLockedServer(managed, tool)) return toolError(`Unknown tool "${tool}" on server "${server}". Use list_tools to see available tools.`);
    if (readOnlyOnly) {
      if (!managed.onDemand && managed.state !== 'up') return toolError(`Server "${server}" is ${managed.state}, try again later.`);
      const prepFailed = await prepare(managed, false);
      if (prepFailed) return prepFailed;
      const target = managed.tools.find(t => t.name === tool);
      if (!target) return toolError(`Unknown tool "${tool}" on server "${server}". Use list_tools to see available tools.`);
      if (!isReadOnlyTool(managed.config, target)) {
        console.warn(`[${managed.name}] refused read-only call to "${loggableToolName(tool)}": tool is not read-only`);
        return toolError(`Tool "${tool}" on server "${server}" is not read-only. Use call_tool instead.`);
      }
    }
    let admitted = false;
    if (locksTool(managed.config.unlock, tool)) {
      if (!gate) return toolError(`Server "${server}" is locked, and a hub running over stdio cannot unlock it.`);
      const verdict = gate.checkToolCall({ managed, ctx, via: 'hub', door: '/hub', tool, args });
      if (!verdict.admit) return verdict.answer;
      admitted = true;
    }
    // The wake stays here rather than being left to the forward, which would
    // do it too: this endpoint answers with tool results, and "failed to
    // start" is a different thing for a caller to read than "tool call
    // failed". Once it is up the forward's own wake is a no-op.
    if (managed.onDemand && (managed.state !== 'up' || !managed.client)) {
      try {
        await managed.wake();
      } catch (error) {
        return toolError(`Server "${server}" failed to start: ${reason(error)}`);
      }
    }
    if (managed.state !== 'up' || !managed.client) return toolError(`Server "${server}" is ${managed.state}, try again later.`);
    gate?.touch(managed.name, callerOf(ctx));
    try {
      // Same forwarding rules as the per-server path, from the same code: a
      // child that asks something reaches the person through this door too.
      // `via: 'hub'` binds the sealed request state to this endpoint — the
      // same tool is reachable both ways, and resuming one call through the
      // other door is not something a caller should be able to do.
      return await forwardToolCall({
        managed,
        tool,
        params: { name: tool, arguments: (args ?? {}) as Record<string, unknown> },
        ctx,
        secret,
        via: 'hub',
        admitted,
        artifacts
      });
    } catch (error) {
      // Aggregate semantics: every failure here is a tool result, never a
      // protocol error, because six meta-tools stand in for every server and
      // one unreachable child must not look like a broken hub.
      return toolError(`Tool call failed: ${reason(error)}`);
    }
  };

  hub.registerTool(
    'call_tool',
    {
      title: 'Call a tool on a server',
      description: descFor('call_tool', 'Call a tool on one of the MCP servers. Arguments must match the schema from get_tool_schema.'),
      inputSchema: callToolInputSchema,
      // No outputSchema, and the only tool here without one. That is a
      // construction rather than an omission: this tool answers with a child's
      // result, so the shape is the child's own and changes with the `tool`
      // argument. A schema here could say no more than "an object", which is
      // less than the caller can already have — get_tool_schema returns the
      // child's own outputSchema, and call_tool hands the matching
      // structuredContent back verbatim.
      //
      // The one place the hub cannot know the answer, so it gives the strongest
      // one. Whatever the named tool does, call_tool does — it may delete, it
      // may reach the whole internet, and forwarding is not the same as
      // vouching. Read the child's own annotations from list_tools for what a
      // particular call would do.
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true }
    },
    (params, ctx) => executeHubToolCall(params, ctx, false)
  );

  hub.registerTool(
    'call_readonly_tool',
    {
      title: 'Call a read-only tool on a server',
      description: descFor(
        'call_readonly_tool',
        'Call a read-only tool on one of the MCP servers (enforced server-side: only tools annotated with readOnlyHint: true and not destructive, or explicitly allowlisted via readOnlyTools, are permitted). Arguments must match the schema from get_tool_schema.'
      ),
      inputSchema: callToolInputSchema,
      annotations: READS
    },
    (params, ctx) => executeHubToolCall(params, ctx, true)
  );

  hub.registerTool(
    'wake_server',
    {
      title: 'Wake a sleeping server',
      description: descFor('wake_server', 'Start an on-demand server now so its first tool call is fast. No-op if it is already running.'),
      inputSchema: z.object({ server: z.string().describe('Server name from list_servers') }),
      outputSchema: wakeServerOutput,
      annotations: LIFECYCLE
    },
    async ({ server }, ctx) => {
      const managed = findServer(server);
      if (!managed) return toolError(`Unknown server "${server}". Use list_servers to see available servers.`);
      if (!managed.onDemand) return toolError(`Server "${server}" is always running.`);
      if (shutFor(managed, ctx)) return toolError(`Server "${server}" is locked. Call one of its tools to get an unlock link for the user.`);
      try {
        await managed.wake();
      } catch (error) {
        return toolError(`Server "${server}" failed to start: ${reason(error)}`);
      }
      managed.markUsed();
      gate?.touch(managed.name, callerOf(ctx));
      return structured({ name: managed.name, status: managed.state, toolCount: managed.tools.length });
    }
  );

  hub.registerTool(
    'sleep_server',
    {
      title: 'Put a server to sleep',
      description: descFor('sleep_server', 'Stop an on-demand server immediately instead of waiting for its idle timeout. It restarts automatically on the next tool call.'),
      inputSchema: z.object({ server: z.string().describe('Server name from list_servers') }),
      outputSchema: sleepServerOutput,
      annotations: LIFECYCLE
    },
    async ({ server }) => {
      const managed = findServer(server);
      if (!managed) return toolError(`Unknown server "${server}". Use list_servers to see available servers.`);
      if (!managed.onDemand) return toolError(`Server "${server}" is always running.`);
      await managed.sleep();
      return structured({ name: managed.name, status: managed.state });
    }
  );

  hub.registerTool(
    'sleep',
    {
      title: 'Sleep for up to 50 seconds',
      description: 'Wait for long-running processes, builds, deployments, or pending tasks to complete before continuing. Returns start/end timestamps and elapsed duration. Maximum 50 seconds per call (due to client MCP timeout); if you need to wait longer, chain consecutive sleep calls.',
      inputSchema: z.object({
        seconds: z.number().min(0).max(50).describe('Number of seconds to sleep (0 to 50). Chain multiple calls for longer waits.')
      }),
      outputSchema: sleepOutput,
      annotations: READS
    },
    async ({ seconds }) => {
      const startMs = Date.now();
      const startedAt = new Date(startMs).toISOString();
      await new Promise<void>(resolve => setTimeout(resolve, Math.round(seconds * 1000)));
      const endMs = Date.now();
      return structured({
        requestedSeconds: seconds,
        elapsedMs: endMs - startMs,
        startedAt,
        endedAt: new Date(endMs).toISOString()
      });
    }
  );

  /**
   * The seventh tool, off unless an operator asks for it.
   *
   * Off by default because every tool a client can see costs context in every
   * conversation that client has, and "six meta-tools instead of N×tools" is
   * the whole argument for the aggregate. This one answers a question most
   * deployments never ask. It is not off for safety: it reports only what the
   * caller's own request already contains, and says nothing about any other
   * client — which is exactly why it exists instead of a tool that hands out
   * the hub's log.
   *
   * Read here rather than at module load so a test can set it per case, and
   * because this function runs once per request anyway.
   */
  // Only on a hub that locks something, and only where something can unlock it.
  if (gate && [...supervisor.servers.values()].some(s => s.config.unlock)) {
    hub.registerTool(
      'request_unlock',
      {
        title: 'Ask the user to unlock a server',
        description: descFor(
          'request_unlock',
          'Get a link the user opens to unlock a locked server for you, before you call its tools. Give the user the url; never open it yourself. ' +
            'list_servers shows which servers are locked.'
        ),
        inputSchema: z.object({ server: z.string().describe('Server name from list_servers') }),
        outputSchema: unlockStatusOutput,
        annotations: LIFECYCLE
      },
      async ({ server }, ctx) => {
        const managed = findServer(server);
        if (!managed) return toolError(`Unknown server "${server}". Use list_servers to see available servers.`);
        if (!managed.config.unlock) return structured({ server, status: 'unlocked', message: `Server "${server}" is not locked.` });
        const window = gate.windowFor(server, callerOf(ctx));
        if (window) return structured({ server, status: 'unlocked', unlockedUntil: new Date(window.expiresAt).toISOString(), message: `Server "${server}" is unlocked for you.` });
        if (!managed.config.hub) {
          return toolError(`Server "${server}" is only reachable through its own connector /${server}/mcp. Call one of its tools there to get a link, or ask the user to unlock it at ${gate.overviewLink()}.`);
        }
        const asked = gate.requestAhead(managed, ctx);
        return structured({
          server,
          status: asked.status,
          ...(asked.status === 'pending' && asked.request
            ? { url: gate.link(asked.request), code: asked.request.code, expiresAt: new Date(asked.request.expiresAt).toISOString() }
            : {}),
          message: asked.message
        });
      }
    );

    hub.registerTool(
      'lock_server',
      {
        title: 'Lock a server again',
        description: descFor('lock_server', 'End your unlocks of a server now, once you are done with it. It can never unlock anything.'),
        inputSchema: z.object({ server: z.string().describe('Server name from list_servers') }),
        outputSchema: lockServerOutput,
        annotations: LIFECYCLE
      },
      async ({ server }, ctx) => {
        const managed = findServer(server);
        if (!managed) return toolError(`Unknown server "${server}". Use list_servers to see available servers.`);
        const caller = callerOf(ctx);
        const ended = caller.clientId ? gate.endUnlocks(server, caller) : 0;
        return structured({ server, locked: true, ended });
      }
    );
  }

  if (booleanEnv('MCP_DIAGNOSTICS', false)) {
    hub.registerTool(
      'describe_connection',
      {
        title: 'Describe this connection',
        description: descFor(
          'describe_connection',
          'Report how you are connected to this hub right now: the protocol era, and whether a server could ask you a question mid-call. ' +
            'Name a server to include its own switch and era in the answer.'
        ),
        inputSchema: z.object({
          server: z.string().optional().describe('Server name from list_servers. Omit to ask about the connection alone.')
        }),
        outputSchema: describeConnectionOutput,
        annotations: READS
      },
      async ({ server }, ctx) => {
        const managed = server === undefined ? undefined : findServer(server);
        if (server !== undefined && !managed) {
          return toolError(`Unknown server "${server}". Use list_servers to see available servers.`);
        }

        // Exactly what forwardToolCall reads, from exactly the same place.
        const envelope = ctx.mcpReq.envelope as Record<string, unknown> | undefined;
        const declared = (envelope?.[CLIENT_CAPABILITIES_META_KEY] as ClientCapabilities | undefined)?.elicitation;

        // A sleeping child has negotiated no era, and asking here must not wake
        // one: this tool reports, it does not act.
        const childEra = managed?.state === 'up' ? managed.client?.getProtocolEra() : undefined;
        const decision = decidePassthrough({ config: managed?.config, declaredElicitation: declared, childEra });

        // Without a named server the first two conditions still hold for every
        // server there is — an operator's global switch and the caller's own
        // capability do not vary by child. The last two do, so an answer that
        // stopped there is reported as "depends", not as a refusal the caller
        // could act on.
        const dependsOnAServer =
          managed === undefined && (decision.refusal === 'child-asleep' || decision.refusal === 'child-era');

        return structured({
          era,
          revision: REVISION[era],
          hubVersion: VERSION,
          caller: { declaresElicitation: declared !== undefined },
          elicitation: dependsOnAServer
            ? { reason: 'you could be asked; whether a given server may ask depends on that server — name one to find out' }
            : {
                wouldForward: decision.forward,
                ...(decision.refusal ? { reason: REFUSAL_REASON[decision.refusal] } : {}),
                ...(managed ? { server: managed.name } : {})
              }
        });
      }
    );
  }

  if (artifacts) {
    registerImageViewerApp(hub, artifacts);
  }

  return hub;
}
