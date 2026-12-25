import { describe, expect, it } from 'vitest';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { buildHubServer } from '../src/hub.js';
import type { ManagedServer, ServerState, Supervisor } from '../src/supervisor.js';

function fakeServer(opts: {
  name: string;
  state: ServerState;
  hub?: boolean;
  unlock?: { tools?: string[] };
  tools?: number;
}): ManagedServer {
  return {
    name: opts.name,
    state: opts.state,
    serverInfo: { title: `${opts.name} title`, name: opts.name },
    tools: Array.from({ length: opts.tools ?? 1 }, (_, i) => ({
      name: `tool_${i}`,
      inputSchema: { type: 'object' }
    })),
    config: {
      hub: opts.hub ?? true,
      ...(opts.unlock ? { unlock: opts.unlock } : {})
    }
  } as unknown as ManagedServer;
}

function fakeSupervisor(servers: ManagedServer[]): Supervisor {
  const map = new Map(servers.map(s => [s.name, s]));
  return {
    servers: map,
    get: (name: string) => map.get(name)
  } as unknown as Supervisor;
}

async function callListServers(servers: ManagedServer[], args: Record<string, unknown> = {}) {
  const hub = buildHubServer(fakeSupervisor(servers), 'secret', 'modern');
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'test-client', version: '1.0.0' });
  await Promise.all([hub.connect(serverTransport), client.connect(clientTransport)]);

  try {
    const result = await client.callTool({ name: 'list_servers', arguments: args });
    expect(result.isError).toBeFalsy();
    return result.structuredContent as {
      servers: Array<{ name: string; status: ServerState; hidden?: true; locked?: boolean; lockedToolCount?: number }>;
      omitted?: Record<string, number>;
    };
  } finally {
    await Promise.all([client.close(), hub.close()]);
  }
}

describe('list_servers filters and omitted counts', () => {
  const sampleServers = [
    fakeServer({ name: 'srv-up', state: 'up' }),
    fakeServer({ name: 'srv-starting', state: 'starting' }),
    fakeServer({ name: 'srv-sleeping', state: 'sleeping' }),
    fakeServer({ name: 'srv-partial-lock', state: 'up', unlock: { tools: ['delete_*'] } }),
    fakeServer({ name: 'srv-whole-lock', state: 'up', unlock: { tools: ['*'] } }),
    fakeServer({ name: 'srv-hidden', state: 'up', hub: false }),
    fakeServer({ name: 'srv-down', state: 'down' }),
    fakeServer({ name: 'srv-stopped', state: 'stopped' }),
    fakeServer({ name: 'srv-unauth', state: 'unauthorized' })
  ];

  it('defaults to up/starting/sleeping, keeps partially locked servers, and omits hidden/whole-locked/down/stopped/unauthorized', async () => {
    const res = await callListServers(sampleServers);
    expect(res.servers.map(s => s.name)).toEqual(['srv-up', 'srv-starting', 'srv-sleeping', 'srv-partial-lock']);
    expect(res.omitted).toEqual({
      locked: 1,
      hidden: 1,
      down: 1,
      stopped: 1,
      unauthorized: 1
    });
  });

  it('filters by explicit status array', async () => {
    const res = await callListServers(sampleServers, { status: ['down', 'unauthorized'] });
    expect(res.servers.map(s => s.name)).toEqual(['srv-down', 'srv-unauth']);
    expect(res.omitted).toEqual({
      up: 2,
      starting: 1,
      sleeping: 1,
      locked: 1,
      hidden: 1,
      stopped: 1
    });
  });

  it('includes whole-locked servers when includeLocked is true', async () => {
    const res = await callListServers(sampleServers, { includeLocked: true });
    expect(res.servers.map(s => s.name)).toEqual([
      'srv-up',
      'srv-starting',
      'srv-sleeping',
      'srv-partial-lock',
      'srv-whole-lock'
    ]);
    expect(res.omitted).toEqual({
      hidden: 1,
      down: 1,
      stopped: 1,
      unauthorized: 1
    });
  });

  it('includes hidden servers when includeHidden is true', async () => {
    const res = await callListServers(sampleServers, { includeHidden: true });
    expect(res.servers.map(s => s.name)).toEqual([
      'srv-up',
      'srv-starting',
      'srv-sleeping',
      'srv-partial-lock',
      'srv-hidden'
    ]);
    expect(res.omitted).toEqual({
      locked: 1,
      down: 1,
      stopped: 1,
      unauthorized: 1
    });
  });

  it('omits the omitted property when all servers match', async () => {
    const res = await callListServers([fakeServer({ name: 'only-up', state: 'up' })]);
    expect(res.servers.map(s => s.name)).toEqual(['only-up']);
    expect(res.omitted).toBeUndefined();
  });
});
