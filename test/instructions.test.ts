import { describe, expect, it } from 'vitest';
import { ConfigError, parseInstructions } from '../src/config.js';
import { buildHubServer } from '../src/hub.js';
import type { Supervisor } from '../src/supervisor.js';

function fakeSupervisor(): Supervisor {
  return {
    servers: new Map(),
    get: () => undefined
  } as unknown as Supervisor;
}

describe('parseInstructions', () => {
  it('returns undefined when absent', () => {
    expect(parseInstructions('{"mcpServers":{}}')).toBeUndefined();
  });

  it('returns undefined for whitespace-only strings', () => {
    expect(parseInstructions('{"mcpServers":{},"instructions":"   \\n "}')).toBeUndefined();
  });

  it('returns trimmed instructions string when present', () => {
    expect(parseInstructions('{"mcpServers":{},"instructions":"  Read AGENTS.md first.  "}')).toBe('Read AGENTS.md first.');
  });

  it('rejects non-string instructions', () => {
    expect(() => parseInstructions('{"mcpServers":{},"instructions":123}')).toThrow(ConfigError);
  });
});

describe('buildHubServer instructions', () => {
  it('builds server with instructions passed in', () => {
    const server = buildHubServer(fakeSupervisor(), 'secret', 'modern', undefined, undefined, 'Check AGENTS.md in repos.');
    expect(server).toBeDefined();
  });
});
