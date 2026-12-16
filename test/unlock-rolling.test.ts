import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';

import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import type { CallToolResult } from '@modelcontextprotocol/client';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import { mintApiToken } from '../src/auth/api-tokens.js';
import { AuthStore, UNLOCK_TOUCH_THROTTLE_MS } from '../src/auth/store.js';
import { parseConfig } from '../src/config.js';
import { createHub } from '../src/index.js';
import { planGrant } from '../src/unlock/cli.js';
import { durationLabel } from '../src/unlock/pages.js';
import { durationChoices, UNLOCK_MAX_MINUTES } from '../src/unlock/policy.js';

const EVERYTHING = path.resolve('node_modules/@modelcontextprotocol/server-everything/dist/index.js');
const ORIGIN = 'http://localhost:3000';
const PASSWORD = 'test-password';
const DAY_MS = 24 * 60 * 60_000;

describe('rolling unlock unit checks', () => {
  it('formats day presets cleanly and includes up to 30 days in choices', () => {
    expect(durationLabel(1440)).toBe('1 day');
    expect(durationLabel(10_080)).toBe('7 days');
    expect(durationLabel(43_200)).toBe('30 days');
    expect(durationChoices({ tools: ['*'], maxMinutes: UNLOCK_MAX_MINUTES, rolling: true }, false)).toEqual([
      15, 30, 60, 120, 240, 1440, 10_080, 43_200
    ]);
  });

  it('throttles rolling grant touches and ignores fixed/once/expired grants', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-hub-rolling-unit-'));
    try {
      const store = new AuthStore(dir);
      const t0 = Date.now();
      const ttlMs = 30 * DAY_MS;
      store.addUnlockGrant({ server: 'rolling', clientId: 'c1', kind: 'window', grantedAt: t0, expiresAt: t0 + ttlMs, ttlMs, by: 'page' });
      store.addUnlockGrant({ server: 'fixed', clientId: 'c1', kind: 'window', grantedAt: t0, expiresAt: t0 + ttlMs, by: 'page' });

      // Within throttle window -> no write
      expect(store.touchUnlockGrants({ server: 'rolling', clientId: 'c1' }, t0 + UNLOCK_TOUCH_THROTTLE_MS - 1)).toBe(false);
      expect(store.unlockGrants(t0)[0]!.expiresAt).toBe(t0 + ttlMs);

      // Fixed grant -> never touched
      expect(store.touchUnlockGrants({ server: 'fixed', clientId: 'c1' }, t0 + DAY_MS)).toBe(false);

      // Past throttle -> slides expiresAt to now + ttlMs
      const t1 = t0 + 10 * DAY_MS;
      expect(store.touchUnlockGrants({ server: 'rolling', clientId: 'c1' }, t1)).toBe(true);
      const rollingGrant = store.unlockGrants(t1).find(g => g.server === 'rolling')!;
      expect(rollingGrant.expiresAt).toBe(t1 + ttlMs);

      // Expired grant -> cannot be resurrected by touch
      expect(store.touchUnlockGrants({ server: 'rolling', clientId: 'c1' }, t1 + ttlMs + 1)).toBe(false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('CLI planGrant supports 30-day rolling windows (5 digits)', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-hub-rolling-cli-'));
    try {
      const store = new AuthStore(dir);
      store.saveApproval('claude', 'http://localhost:1/cb', 'Claude', []);
      const cfg = parseConfig(JSON.stringify({ mcpServers: { box: { command: 'x', unlock: { maxMinutes: 43_200, rolling: true } } } }), {});
      const res = planGrant({ config: cfg, store, server: 'box', minutes: '43200', clientId: 'claude', now: 1_000 });
      expect(res).toEqual({
        server: 'box',
        clientId: 'claude',
        kind: 'window',
        grantedAt: 1_000,
        expiresAt: 1_000 + 43_200 * 60_000,
        ttlMs: 43_200 * 60_000,
        by: 'cli'
      });
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('rolling 30-day unlock end-to-end', () => {
  type Hub = Awaited<ReturnType<typeof createHub>>;
  let dir: string;
  let hub: Hub;
  let baseUrl: string;
  let listen: ReturnType<Hub['app']['listen']>;
  let caller: { token: string; clientId: string };
  let clock = Date.UTC(2026, 11, 16, 12, 0, 0);

  const app = () => hub.app as Parameters<typeof request>[0];
  const text = (result: CallToolResult) => result.content.map(part => ('text' in part ? part.text : '')).join('\n');

  beforeAll(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-hub-rolling-e2e-'));
    const configPath = path.join(dir, 'mcp.json');
    fs.writeFileSync(
      configPath,
      JSON.stringify({
        mcpServers: {
          box: { command: process.execPath, args: [EVERYTHING], unlock: { tools: ['get-sum'], maxMinutes: 43_200, rolling: true } }
        }
      })
    );
    hub = await createHub({ externalUrl: ORIGIN, configPath, dataPath: path.join(dir, 'data'), password: PASSWORD, twoFactor: 'off', idleTimeoutMinutes: 0 });
    await hub.supervisor.waitUntilSettled();
    listen = hub.app.listen(0);
    baseUrl = `http://127.0.0.1:${(listen.address() as AddressInfo).port}`;
  }, 30_000);

  afterAll(async () => {
    listen?.close();
    hub?.stopMaintenance();
    hub?.watcher.stop();
    await hub?.supervisor.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  beforeEach(async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(clock);
    const minted = await mintApiToken(hub.store, ORIGIN, new URL('/hub', ORIGIN), 365, 'rolling-test');
    caller = { token: minted.token, clientId: `token:${minted.id}` };
  });

  afterEach(() => {
    hub.store.revokeUnlockGrants({});
    vi.useRealTimers();
  });

  async function withClient<T>(endpoint: string, fn: (client: Client) => Promise<T>): Promise<T> {
    const client = new Client({ name: 'vitest', version: '0.0.0' });
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`${baseUrl}${endpoint}`), {
        requestInit: { headers: { Authorization: `Bearer ${caller.token}` } }
      })
    );
    try {
      return await fn(client);
    } finally {
      await client.close();
    }
  }

  it('unlocks for 30 days, extends on tool calls (even unlocked tools), ignores tools/list, and expires after 30 days idle', async () => {
    // 1. Call locked tool via /hub -> gets unlock link
    const lockedRes = (await withClient('/hub', c =>
      c.callTool({ name: 'call_tool', arguments: { server: 'box', tool: 'get-sum', arguments: { a: 2, b: 3 } } })
    )) as CallToolResult;
    const link = /http:\/\/localhost:3000(\/unlock\/r\/[\w-]+)/.exec(text(lockedRes))?.[1];
    expect(link).toBeDefined();

    // 2. Unlock page shows "30 days" option and accepts 43200
    const page = await request(app()).get(link!);
    expect(page.status).toBe(200);
    expect(page.text).toContain('<option value="43200">30 days</option>');
    const csrf = /name="csrf" value="([^"]+)"/.exec(page.text)?.[1] ?? '';
    const post = await request(app()).post(link!).type('form').send({ csrf, action: 'unlock', duration: '43200', password: PASSWORD });
    expect(post.status).toBe(200);
    expect(post.text).toContain('30 days of inactivity (rolling)');
    expect(post.text).toContain('(rolling 30 days)');

    const initialExpiry = clock + 30 * DAY_MS;
    expect(hub.store.unlockGrants(clock)[0]).toMatchObject({ expiresAt: initialExpiry, ttlMs: 30 * DAY_MS });

    // 3. Advance 10 days and call list_tools -> must NOT extend expiry
    clock += 10 * DAY_MS;
    vi.setSystemTime(clock);
    await withClient('/hub', c => c.callTool({ name: 'list_tools', arguments: { server: 'box' } }));
    expect(hub.store.unlockGrants(clock)[0]!.expiresAt).toBe(initialExpiry);

    // 4. Advance another 10 days (day 20) and call an UNLOCKED tool (echo) via /hub -> MUST extend expiry to day 50
    clock += 10 * DAY_MS;
    vi.setSystemTime(clock);
    const echoRes = (await withClient('/hub', c =>
      c.callTool({ name: 'call_tool', arguments: { server: 'box', tool: 'echo', arguments: { message: 'ping' } } })
    )) as CallToolResult;
    expect(echoRes.isError).not.toBe(true);
    expect(hub.store.unlockGrants(clock)[0]!.expiresAt).toBe(clock + 30 * DAY_MS);

    // 5. Advance 20 more days (day 40 — past original 30-day window!) and call LOCKED tool via /hub -> MUST succeed and extend to day 70
    clock += 20 * DAY_MS;
    vi.setSystemTime(clock);
    const sumRes = (await withClient('/hub', c =>
      c.callTool({ name: 'call_tool', arguments: { server: 'box', tool: 'get-sum', arguments: { a: 20, b: 22 } } })
    )) as CallToolResult;
    expect(sumRes.isError).not.toBe(true);
    expect(text(sumRes)).toContain('42');
    expect(hub.store.unlockGrants(clock)[0]!.expiresAt).toBe(clock + 30 * DAY_MS);

    // 6. Advance 30 days + 1 minute of complete inactivity -> MUST expire and lock again
    clock += 30 * DAY_MS + 60_000;
    vi.setSystemTime(clock);
    expect(hub.store.unlockGrants(clock)).toEqual([]);
    const expiredRes = (await withClient('/hub', c =>
      c.callTool({ name: 'call_tool', arguments: { server: 'box', tool: 'get-sum', arguments: { a: 1, b: 1 } } })
    )) as CallToolResult;
    expect(expiredRes.isError).toBe(true);
    expect(text(expiredRes)).toContain('is locked');
  });
});
