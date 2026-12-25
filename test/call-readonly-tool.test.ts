import { describe, expect, it, vi } from 'vitest';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import type { Tool } from '@modelcontextprotocol/server';
import { buildHubServer } from '../src/hub.js';
import { diffConfigs, parseConfig } from '../src/config.js';
import { isReadOnlyTool } from '../src/tool-filter.js';
import type { ManagedServer, ServerState, Supervisor } from '../src/supervisor.js';

function fakeServer(opts: {
  name: string;
  state?: ServerState;
  hub?: boolean;
  onDemand?: boolean;
  hasSnapshot?: boolean;
  tools: Tool[];
  allowTools?: string[];
  denyTools?: string[];
  readOnlyTools?: string[];
  nonReadOnlyTools?: string[];
  unlock?: { tools: string[]; maxMinutes: number };
}) {
  const request = vi.fn(async (req: { method: string; params?: { name?: string; arguments?: Record<string, unknown> } }) => ({
    content: [{ type: 'text' as const, text: `ran:${req.params?.name}:${JSON.stringify(req.params?.arguments ?? {})}` }]
  }));
  const mockClient = {
    request,
    getProtocolEra: () => 'modern' as const
  };
  const wake = vi.fn(async () => {
    server.state = 'up';
    server.client = mockClient;
  });

  const server = {
    name: opts.name,
    state: opts.state ?? 'up',
    onDemand: opts.onDemand ?? false,
    hasSnapshot: opts.hasSnapshot ?? true,
    tools: opts.tools,
    client: (opts.state ?? 'up') === 'up' ? mockClient : undefined,
    wake,
    markUsed: vi.fn(),
    track: <T>(p: Promise<T>) => p,
    touch: vi.fn(),
    config: {
      hub: opts.hub ?? true,
      ...(opts.allowTools ? { allowTools: opts.allowTools } : {}),
      ...(opts.denyTools ? { denyTools: opts.denyTools } : {}),
      ...(opts.readOnlyTools ? { readOnlyTools: opts.readOnlyTools } : {}),
      ...(opts.nonReadOnlyTools ? { nonReadOnlyTools: opts.nonReadOnlyTools } : {}),
      ...(opts.unlock ? { unlock: opts.unlock } : {})
    }
  };

  return { server: server as unknown as ManagedServer, callTool: request, wake };
}

function fakeSupervisor(servers: ManagedServer[]): Supervisor {
  const map = new Map(servers.map(s => [s.name, s]));
  return {
    servers: map,
    get: (name: string) => map.get(name)
  } as unknown as Supervisor;
}

async function withHubClient<T>(
  servers: ManagedServer[],
  fn: (client: Client) => Promise<T>,
  toolDescriptions?: Record<string, string>
): Promise<T> {
  const hub = buildHubServer(fakeSupervisor(servers), 'secret', 'modern', undefined, undefined, undefined, toolDescriptions);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'test-client', version: '1.0.0' });
  await Promise.all([hub.connect(serverTransport), client.connect(clientTransport)]);
  try {
    return await fn(client);
  } finally {
    await Promise.all([client.close(), hub.close()]);
  }
}

describe('isReadOnlyTool', () => {
  it('allows tools with readOnlyHint: true and not destructive', () => {
    expect(isReadOnlyTool({}, { name: 'read_file', annotations: { readOnlyHint: true, destructiveHint: false } })).toBe(true);
    expect(isReadOnlyTool({}, { name: 'read_file', annotations: { readOnlyHint: true } })).toBe(true);
  });

  it('rejects tools with readOnlyHint: false, destructiveHint: true, or missing annotations', () => {
    expect(isReadOnlyTool({}, { name: 'write_file', annotations: { readOnlyHint: false } })).toBe(false);
    expect(isReadOnlyTool({}, { name: 'weird_tool', annotations: { readOnlyHint: true, destructiveHint: true } })).toBe(false);
    expect(isReadOnlyTool({}, { name: 'plain_tool' })).toBe(false);
  });

  it('respects readOnlyTools allowlist and gives nonReadOnlyTools highest precedence', () => {
    expect(isReadOnlyTool({ readOnlyTools: ['get_*'] }, { name: 'get_status' })).toBe(true);
    expect(
      isReadOnlyTool(
        { readOnlyTools: ['get_*'], nonReadOnlyTools: ['get_secret'] },
        { name: 'get_secret', annotations: { readOnlyHint: true, destructiveHint: false } }
      )
    ).toBe(false);
  });
});

describe('call_readonly_tool meta-tool', () => {
  const sampleTools: Tool[] = [
    { name: 'read_file', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true, destructiveHint: false } },
    { name: 'write_file', inputSchema: { type: 'object' }, annotations: { readOnlyHint: false, destructiveHint: true } },
    { name: 'unannotated_get', inputSchema: { type: 'object' } },
    { name: 'lying_read', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true, destructiveHint: false } }
  ];

  it('registers call_readonly_tool with readOnlyHint: true and supports toolDescriptions', async () => {
    const { server } = fakeServer({ name: 'dev', tools: sampleTools });
    await withHubClient(
      [server],
      async client => {
        const { tools } = await client.listTools();
        const ro = tools.find(t => t.name === 'call_readonly_tool');
        expect(ro).toBeDefined();
        expect(ro?.description).toBe('Custom readonly desc');
        expect(ro?.annotations).toEqual({
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false
        });
      },
      { call_readonly_tool: 'Custom readonly desc' }
    );
  });

  it('forwards read-only tools and rejects non-read-only tools', async () => {
    const { server, callTool } = fakeServer({
      name: 'dev',
      tools: sampleTools,
      readOnlyTools: ['unannotated_*'],
      nonReadOnlyTools: ['lying_read']
    });

    await withHubClient([server], async client => {
      const ok = await client.callTool({ name: 'call_readonly_tool', arguments: { server: 'dev', tool: 'read_file', arguments: { path: '/a' } } });
      expect(ok.isError).toBeFalsy();
      expect(callTool).toHaveBeenCalledTimes(1);

      const okOverride = await client.callTool({ name: 'call_readonly_tool', arguments: { server: 'dev', tool: 'unannotated_get' } });
      expect(okOverride.isError).toBeFalsy();
      expect(callTool).toHaveBeenCalledTimes(2);

      const deniedWrite = await client.callTool({ name: 'call_readonly_tool', arguments: { server: 'dev', tool: 'write_file' } });
      expect(deniedWrite.isError).toBe(true);
      expect((deniedWrite.content as Array<{ text: string }>)[0].text).toContain('is not read-only');

      const deniedOverride = await client.callTool({ name: 'call_readonly_tool', arguments: { server: 'dev', tool: 'lying_read' } });
      expect(deniedOverride.isError).toBe(true);
      expect(callTool).toHaveBeenCalledTimes(2);
    });
  });

  it('enforces hub: false, allowTools/denyTools, and unlock policy', async () => {
    const hidden = fakeServer({ name: 'hidden', hub: false, tools: sampleTools });
    const filtered = fakeServer({ name: 'filtered', denyTools: ['read_file'], tools: sampleTools });
    const locked = fakeServer({ name: 'locked', unlock: { tools: ['read_file'], maxMinutes: 30 }, tools: sampleTools });

    await withHubClient([hidden.server, filtered.server, locked.server], async client => {
      const rHidden = await client.callTool({ name: 'call_readonly_tool', arguments: { server: 'hidden', tool: 'read_file' } });
      expect(rHidden.isError).toBe(true);
      expect(hidden.callTool).not.toHaveBeenCalled();

      const rFiltered = await client.callTool({ name: 'call_readonly_tool', arguments: { server: 'filtered', tool: 'read_file' } });
      expect(rFiltered.isError).toBe(true);
      expect(filtered.callTool).not.toHaveBeenCalled();

      const rLocked = await client.callTool({ name: 'call_readonly_tool', arguments: { server: 'locked', tool: 'read_file' } });
      expect(rLocked.isError).toBe(true);
      expect((rLocked.content as Array<{ text: string }>)[0].text).toContain('is locked');
      expect(locked.callTool).not.toHaveBeenCalled();
    });
  });

  it('does not wake a sleeping on-demand server when rejecting a non-read-only tool, but wakes for a read-only tool', async () => {
    const sleeping = fakeServer({
      name: 'sleepy',
      state: 'sleeping',
      onDemand: true,
      hasSnapshot: true,
      tools: sampleTools
    });

    await withHubClient([sleeping.server], async client => {
      const rejected = await client.callTool({ name: 'call_readonly_tool', arguments: { server: 'sleepy', tool: 'write_file' } });
      expect(rejected.isError).toBe(true);
      expect(sleeping.wake).not.toHaveBeenCalled();

      const allowed = await client.callTool({ name: 'call_readonly_tool', arguments: { server: 'sleepy', tool: 'read_file' } });
      expect(allowed.isError).toBeFalsy();
      expect(sleeping.wake).toHaveBeenCalledTimes(1);
      expect(sleeping.callTool).toHaveBeenCalledTimes(1);
    });
  });
});

describe('config parsing and hot-reload for readOnlyTools / nonReadOnlyTools', () => {
  it('parses readOnlyTools and nonReadOnlyTools and treats changes as retuned (no restart)', () => {
    const before = parseConfig(JSON.stringify({ mcpServers: { s: { command: 'x', readOnlyTools: ['get_*'] } } }));
    const after = parseConfig(
      JSON.stringify({ mcpServers: { s: { command: 'x', readOnlyTools: ['get_*', 'list_*'], nonReadOnlyTools: ['get_secret'] } } })
    );
    expect(after.get('s')?.readOnlyTools).toEqual(['get_*', 'list_*']);
    expect(after.get('s')?.nonReadOnlyTools).toEqual(['get_secret']);
    const diff = diffConfigs(before, after);
    expect(diff.changed).toEqual([]);
    expect(diff.retuned).toEqual(['s']);
  });
});
