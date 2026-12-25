import { describe, expect, it } from 'vitest';
import { diffConfigs, parseConfig } from '../src/config.js';
import { searchHubTools, serverDisplayDescription, serverStatusReason, toolOneLineDescription } from '../src/hub-search.js';
import type { ManagedServer } from '../src/supervisor.js';

function fakeServer(overrides: Partial<ManagedServer> & { name: string }): ManagedServer {
  return {
    config: {
      kind: 'remote',
      transport: 'http',
      url: 'https://example.test/mcp',
      headers: {},
      hub: true
    },
    state: 'up',
    serverInfo: undefined,
    tools: [],
    onDemand: false,
    hasSnapshot: true,
    ...overrides
  } as ManagedServer;
}

describe('custom server descriptions, instructions, and tags in config', () => {
  it('parses description, instructions, and tags and trims whitespace', () => {
    const cfg = parseConfig(
      JSON.stringify({
        mcpServers: {
          finanzas: {
            url: 'https://example.test/mcp',
            description: '  MoneyMatter SOLO LECTURA  ',
            instructions: '  Usar solo para consultas de saldos y gastos.  ',
            tags: [' finanzas ', '', 'lectura']
          },
          vacio: {
            url: 'https://example.test/mcp2',
            instructions: '   \n  '
          }
        }
      }),
      {}
    );
    const entry = cfg.get('finanzas')!;
    expect(entry.description).toBe('MoneyMatter SOLO LECTURA');
    expect(entry.instructions).toBe('Usar solo para consultas de saldos y gastos.');
    expect(entry.tags).toEqual(['finanzas', 'lectura']);
    expect(cfg.get('vacio')!.instructions).toBeUndefined();
  });

  it('rejects non-string description/instructions or non-string-array tags', () => {
    expect(() =>
      parseConfig(JSON.stringify({ mcpServers: { a: { url: 'https://example.test/mcp', description: 123 } } }), {})
    ).toThrow('"description" must be a string');
    expect(() =>
      parseConfig(JSON.stringify({ mcpServers: { a: { url: 'https://example.test/mcp', instructions: true } } }), {})
    ).toThrow('"instructions" must be a string');
    expect(() =>
      parseConfig(JSON.stringify({ mcpServers: { a: { url: 'https://example.test/mcp', tags: [1] } } }), {})
    ).toThrow('"tags"');
  });

  it('treats description/instructions/tags changes as retuned without restarting the child', () => {
    const before = parseConfig(JSON.stringify({ mcpServers: { a: { url: 'https://example.test/mcp', description: 'Old' } } }), {});
    const after = parseConfig(
      JSON.stringify({
        mcpServers: { a: { url: 'https://example.test/mcp', description: 'New', instructions: 'Read AGENTS.md first.', tags: ['tag1'] } }
      }),
      {}
    );
    const diff = diffConfigs(before, after);
    expect(diff.changed).toEqual([]);
    expect(diff.retuned).toEqual(['a']);
  });
});

describe('hub display helpers', () => {
  it('prefers custom description over upstream title/name', () => {
    const s = fakeServer({
      name: 'mm',
      serverInfo: { name: 'upstream-name', version: '1.0.0', title: 'Upstream Title' } as ManagedServer['serverInfo'],
      config: {
        kind: 'remote',
        transport: 'http',
        url: 'https://example.test/mcp',
        headers: {},
        hub: true,
        description: 'Custom Override'
      }
    });
    expect(serverDisplayDescription(s)).toBe('Custom Override');
  });

  it('falls back to annotations.title when description is empty', () => {
    expect(toolOneLineDescription('', { title: 'List Directory Contents' })).toBe('List Directory Contents');
    expect(toolOneLineDescription('First line\nSecond line', { title: 'Ignored' })).toBe('First line');
  });

  it('returns statusReason for unauthorized and down servers', () => {
    expect(serverStatusReason(fakeServer({ name: 'u', state: 'unauthorized' }))).toBe('upstream login required');
    expect(serverStatusReason(fakeServer({ name: 'd', state: 'down', lastError: 'ECONNREFUSED' }))).toBe('ECONNREFUSED');
    expect(serverStatusReason(fakeServer({ name: 'ok', state: 'up', lastError: 'old error' }))).toBeUndefined();
  });
});

describe('searchHubTools', () => {
  const servers: ManagedServer[] = [
    fakeServer({
      name: 'moneymatter-consulta',
      config: {
        kind: 'remote',
        transport: 'http',
        url: 'https://example.test/mm',
        headers: {},
        hub: true,
        description: 'Finanzas solo lectura',
        instructions: 'Usar para consultar saldos y movimientos sin modificar datos.',
        tags: ['saldos', 'contabilidad']
      },
      tools: [
        {
          name: 'get_account_balance',
          description: 'Obtiene el saldo actual de una cuenta bancaria.',
          inputSchema: {
            type: 'object',
            properties: {
              account_id: { type: 'string', description: 'Identificador único de la cuenta' },
              currency: { type: 'string', enum: ['ARS', 'USD'] }
            }
          }
        },
        {
          name: 'list_movements',
          description: 'Lista movimientos recientes.',
          inputSchema: {
            type: 'object',
            properties: {
              filter: {
                type: 'object',
                properties: {
                  account_id: { type: 'string' },
                  status: { type: 'string', enum: ['pending', 'settled'] }
                }
              }
            }
          }
        }
      ]
    }),
    fakeServer({
      name: 'spotify',
      state: 'sleeping',
      config: {
        kind: 'remote',
        transport: 'http',
        url: 'https://example.test/sp',
        headers: {},
        hub: true,
        description: 'Música y playlists'
      },
      tools: [
        {
          name: 'play_track',
          description: 'Reproduce una canción.',
          inputSchema: { type: 'object', properties: { track_uri: { type: 'string' } } }
        }
      ]
    }),
    fakeServer({
      name: 'uala',
      state: 'unauthorized',
      config: {
        kind: 'remote',
        transport: 'http',
        url: 'https://example.test/uala',
        headers: {},
        hub: true,
        description: 'Billetera virtual Ualá'
      },
      tools: []
    })
  ];

  it('matches silently inside inputSchema (keys, nested keys, enums) without returning the schema', () => {
    const res = searchHubTools(servers, { query: 'pending' });
    expect(res.total).toBe(1);
    expect(res.results[0].tool).toBe('list_movements');
    expect(res.results[0].matchedIn).toContain('schema');
    expect(res.results[0].matchedFields).toEqual(['filter.status']);
    expect(res.results[0]).not.toHaveProperty('inputSchema');
  });

  it('ranks tool name matches above schema-only matches', () => {
    const res = searchHubTools(servers, { query: 'account_id' });
    expect(res.total).toBe(2);
    expect(res.results.every(r => r.matchedIn.includes('schema'))).toBe(true);
    expect(res.results[0].matchedFields).toContain('account_id');
  });

  it('matches accents-insensitively across custom server descriptions and tags', () => {
    const res = searchHubTools(servers, { query: 'musica' });
    expect(res.total).toBe(1);
    expect(res.results[0].server).toBe('spotify');
    expect(res.results[0].status).toBe('sleeping');

    const excluded = searchHubTools(servers, { query: 'musica', includeSleeping: false });
    expect(excluded.total).toBe(0);
  });

  it('falls back to partial OR matching when multi-token AND has no hits', () => {
    const res = searchHubTools(servers, { query: 'balance nonexistent' });
    expect(res.matchMode).toBe('partial');
    expect(res.total).toBe(1);
    expect(res.results[0].tool).toBe('get_account_balance');
  });

  it('paginates results with limit, offset, hasMore and nextOffset', () => {
    const page1 = searchHubTools(servers, { query: 'moneymatter', limit: 1, offset: 0 });
    expect(page1.total).toBe(2);
    expect(page1.results).toHaveLength(1);
    expect(page1.hasMore).toBe(true);
    expect(page1.nextOffset).toBe(1);

    const page2 = searchHubTools(servers, { query: 'moneymatter', limit: 1, offset: page1.nextOffset });
    expect(page2.total).toBe(2);
    expect(page2.results).toHaveLength(1);
    expect(page2.hasMore).toBe(false);
    expect(page2.nextOffset).toBeUndefined();
  });

  it('reports matching servers with 0 indexed tools in unindexedServers', () => {
    const res = searchHubTools(servers, { query: 'uala' });
    expect(res.total).toBe(0);
    expect(res.unindexedServers).toEqual([
      {
        name: 'uala',
        status: 'unauthorized',
        description: 'Billetera virtual Ualá',
        statusReason: 'upstream login required'
      }
    ]);
  });

  it('matches keywords inside per-server instructions', () => {
    const res = searchHubTools(servers, { query: 'modificar' });
    expect(res.total).toBe(2);
    expect(res.results.every(r => r.server === 'moneymatter-consulta')).toBe(true);
    expect(res.results[0].matchedIn).toContain('server');
  });
});
