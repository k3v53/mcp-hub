import { describe, expect, it } from 'vitest';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { ConfigError, parseToolDescriptions } from '../src/config.js';
import { buildHubServer } from '../src/hub.js';
import type { Supervisor } from '../src/supervisor.js';

function fakeSupervisor(): Supervisor {
  return {
    servers: new Map(),
    get: () => undefined
  } as unknown as Supervisor;
}

describe('parseToolDescriptions', () => {
  it('returns undefined when absent', () => {
    expect(parseToolDescriptions('{"mcpServers":{}}')).toBeUndefined();
  });

  it('returns undefined when all entries are whitespace-only', () => {
    expect(parseToolDescriptions('{"mcpServers":{},"toolDescriptions":{"list_servers":"  \\n "}}')).toBeUndefined();
  });

  it('returns trimmed entries and drops blank ones', () => {
    expect(
      parseToolDescriptions(
        JSON.stringify({
          mcpServers: {},
          toolDescriptions: {
            list_servers: '  Check first for Telegram, WhatsApp, Discord.  ',
            search_tools: '   ',
            call_tool: 'Invoke a tool.'
          }
        })
      )
    ).toEqual({
      list_servers: 'Check first for Telegram, WhatsApp, Discord.',
      call_tool: 'Invoke a tool.'
    });
  });

  it('rejects non-object and array values', () => {
    expect(() => parseToolDescriptions('{"mcpServers":{},"toolDescriptions":"oops"}')).toThrow(ConfigError);
    expect(() => parseToolDescriptions('{"mcpServers":{},"toolDescriptions":["a"]}')).toThrow(ConfigError);
    expect(() => parseToolDescriptions('{"mcpServers":{},"toolDescriptions":null}')).toThrow(ConfigError);
  });

  it('rejects non-string entry values', () => {
    expect(() => parseToolDescriptions('{"mcpServers":{},"toolDescriptions":{"list_servers":42}}')).toThrow(ConfigError);
  });
});

describe('buildHubServer toolDescriptions', () => {
  it('overrides configured meta-tool descriptions and keeps defaults for others', async () => {
    const customListDesc = 'Check first for messaging (Telegram, WhatsApp, Discord), browsers, and homelab.';
    const hub = buildHubServer(fakeSupervisor(), 'secret', 'modern', undefined, undefined, undefined, {
      list_servers: customListDesc
    });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'test-client', version: '1.0.0' });
    await Promise.all([hub.connect(serverTransport), client.connect(clientTransport)]);

    try {
      const { tools } = await client.listTools();
      const listServers = tools.find(t => t.name === 'list_servers');
      const searchTools = tools.find(t => t.name === 'search_tools');
      expect(listServers?.description).toBe(customListDesc);
      expect(searchTools?.description).toContain('Search tools across all exposed servers');
    } finally {
      await Promise.all([client.close(), hub.close()]);
    }
  });
});
