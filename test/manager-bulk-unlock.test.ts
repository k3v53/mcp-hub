import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import express from 'express';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { OperatorFactors } from '../src/auth/factors.js';
import { SESSION_COOKIE } from '../src/auth/session.js';
import { AuthStore } from '../src/auth/store.js';
import type { ConfigWatcher } from '../src/config.js';
import { createBulkUnlockRouter, formatDurationEs } from '../src/manager/bulk-unlock.js';
import { createManagerRoutes } from '../src/manager/routes.js';
import type { Supervisor } from '../src/supervisor.js';
import type { UnlockPolicy } from '../src/unlock/policy.js';

const PASSWORD = 'bulk-unlock-test-password';
const ORIGIN = 'http://localhost:3000';

function extractCookie(setCookie: string[] | string | undefined, name: string): string | undefined {
  const list = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
  return list.find(entry => entry.startsWith(`${name}=`))?.split(';')[0];
}

function extractCsrf(html: string): string {
  const match = /name="csrf" value="([^"]+)"/.exec(html);
  if (!match) throw new Error('missing csrf input');
  return match[1];
}

describe('AuthStore bulk unlock helpers', () => {
  let dir: string;
  let store: AuthStore;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-hub-bulk-store-'));
    store = new AuthStore(dir);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('writes state.json exactly once when adding 30 grants (10 servers x 3 clients)', () => {
    const renameSpy = vi.spyOn(fs, 'renameSync');
    const now = Date.now();
    const grants = [];
    for (let s = 1; s <= 10; s++) {
      for (let c = 1; c <= 3; c++) {
        grants.push({
          server: `srv-${s}`,
          clientId: `client-${c}`,
          kind: 'window' as const,
          grantedAt: now,
          expiresAt: now + 60 * 60_000,
          by: 'page' as const
        });
      }
    }

    const ids = store.addUnlockGrantsBulk(grants);
    const stateRenames = renameSpy.mock.calls.filter(([, dst]) => String(dst).endsWith('state.json'));

    expect(ids).toHaveLength(30);
    expect(stateRenames).toHaveLength(1);
    expect(store.unlockGrants(now)).toHaveLength(30);
  });

  it('replaces existing live window grants for the same (server, clientId) without duplicates', () => {
    const now = Date.now();
    store.addUnlockGrant({
      server: 'srv-a',
      clientId: 'client-1',
      kind: 'window',
      grantedAt: now - 60_000,
      expiresAt: now + 10 * 60_000,
      by: 'page'
    });
    store.addUnlockGrant({
      server: 'srv-a',
      clientId: 'client-1',
      kind: 'window',
      grantedAt: now - 30_000,
      expiresAt: now + 15 * 60_000,
      by: 'page'
    });
    store.addUnlockGrant({
      server: 'srv-b',
      clientId: 'client-1',
      kind: 'window',
      grantedAt: now - 30_000,
      expiresAt: now + 15 * 60_000,
      by: 'page'
    });

    store.addUnlockGrantsBulk([
      {
        server: 'srv-a',
        clientId: 'client-1',
        kind: 'window',
        grantedAt: now,
        expiresAt: now + 120 * 60_000,
        ttlMs: 120 * 60_000,
        by: 'page'
      },
      {
        server: 'srv-a',
        clientId: 'client-1',
        kind: 'window',
        grantedAt: now + 1,
        expiresAt: now + 180 * 60_000,
        ttlMs: 180 * 60_000,
        by: 'page'
      }
    ]);

    const live = store.unlockGrants(now);
    const srvA = live.filter(g => g.server === 'srv-a' && g.clientId === 'client-1');
    const srvB = live.filter(g => g.server === 'srv-b' && g.clientId === 'client-1');

    expect(srvA).toHaveLength(1);
    expect(srvA[0]!.expiresAt).toBe(now + 180 * 60_000);
    expect(srvB).toHaveLength(1);
  });

  it('revokes multiple (server, clientId) pairs atomically in one write', () => {
    const now = Date.now();
    store.addUnlockGrantsBulk([
      { server: 'srv-a', clientId: 'c1', kind: 'window', grantedAt: now, expiresAt: now + 60_000, by: 'page' },
      { server: 'srv-b', clientId: 'c1', kind: 'window', grantedAt: now, expiresAt: now + 60_000, by: 'page' },
      { server: 'srv-a', clientId: 'c2', kind: 'window', grantedAt: now, expiresAt: now + 60_000, by: 'page' }
    ]);

    const renameSpy = vi.spyOn(fs, 'renameSync');
    const revoked = store.revokeUnlockGrantsBulk([
      { server: 'srv-a', clientId: 'c1' },
      { server: 'srv-b', clientId: 'c1' }
    ]);
    const stateRenames = renameSpy.mock.calls.filter(([, dst]) => String(dst).endsWith('state.json'));

    expect(revoked).toBe(2);
    expect(stateRenames).toHaveLength(1);
    const remaining = store.unlockGrants(now);
    expect(remaining).toHaveLength(1);
    expect(remaining[0]!.server).toBe('srv-a');
    expect(remaining[0]!.clientId).toBe('c2');
  });

  it('does not touch disk when bulk helpers receive empty arrays', () => {
    const renameSpy = vi.spyOn(fs, 'renameSync');
    expect(store.addUnlockGrantsBulk([])).toEqual([]);
    expect(store.revokeUnlockGrantsBulk([])).toBe(0);
    expect(renameSpy).not.toHaveBeenCalled();
  });
});

describe('/manager/bulk-unlock routes', () => {
  let dir: string;
  let store: AuthStore;
  let app: express.Express;
  let poke: ReturnType<typeof vi.fn<() => void>>;
  let policies: Map<string, UnlockPolicy>;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-hub-bulk-route-'));
    store = new AuthStore(dir);
    poke = vi.fn<() => void>();

    store.saveApproval('client-alpha', 'https://alpha.example/cb', 'Alpha Client', [`${ORIGIN}/hub/mcp`]);
    store.saveApproval('client-beta', 'https://beta.example/cb', 'Beta Client', [`${ORIGIN}/hub/mcp`]);
    store.saveApproval('client-gamma', 'https://gamma.example/cb', undefined, [`${ORIGIN}/hub/mcp`]);

    policies = new Map<string, UnlockPolicy>();
    for (let i = 1; i <= 10; i++) {
      policies.set(`srv-${String(i).padStart(2, '0')}`, {
        tools: ['*'],
        maxMinutes: i === 1 ? 60 : i === 2 ? 240 : 1440,
        ...(i % 2 === 0 ? { rolling: true } : {})
      });
    }

    const entries: Array<[string, { kind: 'remote'; url: string; unlock?: UnlockPolicy }]> = [
      ...Array.from(policies.entries(), ([name, unlock]): [string, { kind: 'remote'; url: string; unlock?: UnlockPolicy }] => [
        name,
        { kind: 'remote', url: `https://${name}.example`, unlock }
      ]),
      ['unlocked-srv', { kind: 'remote', url: 'https://unlocked.example' }]
    ];
    const fakeWatcher = { current: new Map(entries) } as unknown as ConfigWatcher;

    const fakeSupervisor = {
      servers: new Map(),
      get: () => undefined
    } as unknown as Supervisor;

    const factors = new OperatorFactors({ password: PASSWORD }, store);
    const bulkUnlockRouter = createBulkUnlockRouter({
      store,
      watcher: fakeWatcher,
      poke
    });

    app = express();
    app.use(
      '/manager',
      createManagerRoutes({
        store,
        factors,
        supervisor: fakeSupervisor,
        watcher: fakeWatcher,
        externalUrl: ORIGIN,
        bulkUnlockRouter,
        poke
      })
    );
  });

  afterEach(() => {
    vi.restoreAllMocks();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  async function loginCookie(): Promise<string> {
    const res = await request(app).post('/manager/login').type('form').send({ password: PASSWORD });
    expect(res.status).toBe(303);
    const cookie = extractCookie(res.headers['set-cookie'], SESSION_COOKIE);
    expect(cookie).toBeDefined();
    return cookie!;
  }

  it('preloads clients/servers from query params, preselects max cap, renders preview and has no scripts', async () => {
    const cookie = await loginCookie();
    const res = await request(app)
      .get('/manager/bulk-unlock?client=client-alpha&client=client-gamma&server=srv-01&server=srv-02')
      .set('Cookie', cookie);

    expect(res.status).toBe(200);
    expect(res.text).not.toMatch(/<script/i);
    expect(res.text).toContain('Alpha Client');
    expect(res.text).toContain('rolling');
    expect(res.text).toContain('fija');
    expect(res.text).toContain('máx. 1 día');
    expect(res.text).toContain('máx. 1 hora');
    expect(res.text).toMatch(/value="client-alpha" checked/);
    expect(res.text).toMatch(/value="client-gamma" checked/);
    expect(res.text).not.toMatch(/value="client-beta" checked/);
    expect(res.text).toMatch(/value="srv-01" checked/);
    expect(res.text).toMatch(/value="srv-02" checked/);
    // Selected servers have max 60 and 240, so max cap (240) is preselected by default.
    expect(res.text).toMatch(/<option value="240" selected>4 horas \(máximo\)<\/option>/);
    expect(res.text).toContain('<strong>2 servidores</strong> × <strong>2 clientes</strong> = <strong>4 grants</strong>');
    expect(res.text).toContain('Se aplicará tope máximo en: srv-01 (1 hora).');
  });

  it('unlocks 10 servers x 3 clients in one atomic write, caps per server policy, sets rolling ttlMs and calls poke once', async () => {
    const cookie = await loginCookie();
    const page = await request(app).get('/manager/bulk-unlock').set('Cookie', cookie);
    const csrf = extractCsrf(page.text);
    const servers = [...policies.keys()];
    const clients = ['client-alpha', 'client-beta', 'client-gamma'];

    const renameSpy = vi.spyOn(fs, 'renameSync');
    const post = await request(app)
      .post('/manager/bulk-unlock')
      .set('Cookie', cookie)
      .type('form')
      .send({
        csrf,
        action: 'unlock',
        duration: '1440',
        server: servers,
        client: clients
      });

    const stateRenames = renameSpy.mock.calls.filter(([, dst]) => String(dst).endsWith('state.json'));
    expect(stateRenames).toHaveLength(1);
    expect(poke).toHaveBeenCalledTimes(1);
    expect(post.status).toBe(303);
    expect(post.headers.location).toContain('status=ok');
    expect(post.headers.location).toContain('created=30');
    expect(post.headers.location).toContain('capped=srv-01%2Csrv-02');

    const grants = store.unlockGrants();
    expect(grants).toHaveLength(30);
    const srv1 = grants.find(g => g.server === 'srv-01' && g.clientId === 'client-alpha')!;
    const srv2 = grants.find(g => g.server === 'srv-02' && g.clientId === 'client-alpha')!;
    const srv3 = grants.find(g => g.server === 'srv-03' && g.clientId === 'client-alpha')!;
    expect(srv1.expiresAt - srv1.grantedAt).toBe(60 * 60_000);
    expect(srv1.ttlMs).toBeUndefined();
    expect(srv2.expiresAt - srv2.grantedAt).toBe(240 * 60_000);
    expect(srv2.ttlMs).toBe(240 * 60_000);
    expect(srv3.expiresAt - srv3.grantedAt).toBe(1440 * 60_000);

    const follow = await request(app).get(post.headers.location!).set('Cookie', cookie);
    expect(follow.status).toBe(200);
    expect(follow.text).toContain('30 creados');
    expect(follow.text).toContain('srv-01, srv-02');
  });

  it('renews existing window grants without duplicating and revokes in bulk', async () => {
    const cookie = await loginCookie();
    const page = await request(app).get('/manager/bulk-unlock').set('Cookie', cookie);
    const csrf = extractCsrf(page.text);

    await request(app)
      .post('/manager/bulk-unlock')
      .set('Cookie', cookie)
      .type('form')
      .send({ csrf, action: 'unlock', duration: '60', server: ['srv-01', 'srv-02'], client: 'client-alpha' });
    expect(store.unlockGrants()).toHaveLength(2);

    const renew = await request(app)
      .post('/manager/bulk-unlock')
      .set('Cookie', cookie)
      .type('form')
      .send({ csrf, action: 'unlock', duration: '120', server: ['srv-01', 'srv-02'], client: 'client-alpha' });
    expect(renew.status).toBe(303);
    expect(renew.headers.location).toContain('created=0');
    expect(renew.headers.location).toContain('renewed=2');
    expect(store.unlockGrants()).toHaveLength(2);

    poke.mockClear();
    const lock = await request(app)
      .post('/manager/bulk-unlock')
      .set('Cookie', cookie)
      .type('form')
      .send({ csrf, action: 'lock', server: ['srv-01', 'srv-02'], client: 'client-alpha' });
    expect(lock.status).toBe(303);
    expect(lock.headers.location).toContain('action=lock');
    expect(lock.headers.location).toContain('revoked=2');
    expect(poke).toHaveBeenCalledTimes(1);
    expect(store.unlockGrants()).toHaveLength(0);
  });

  it('rejects missing CSRF, non-lockable servers, unapproved clients and invalid inputs', async () => {
    const cookie = await loginCookie();
    const page = await request(app).get('/manager/bulk-unlock').set('Cookie', cookie);
    const csrf = extractCsrf(page.text);

    const noCsrf = await request(app)
      .post('/manager/bulk-unlock')
      .set('Cookie', cookie)
      .type('form')
      .send({ action: 'unlock', duration: '60', server: 'srv-01', client: 'client-alpha' });
    expect(noCsrf.status).toBe(403);

    const nonLockable = await request(app)
      .post('/manager/bulk-unlock')
      .set('Cookie', cookie)
      .type('form')
      .send({ csrf, action: 'unlock', duration: '60', server: 'unlocked-srv', client: 'client-alpha' });
    expect(nonLockable.status).toBe(400);
    expect(store.unlockGrants()).toHaveLength(0);

    const unapproved = await request(app)
      .post('/manager/bulk-unlock')
      .set('Cookie', cookie)
      .type('form')
      .send({ csrf, action: 'unlock', duration: '60', server: 'srv-01', client: 'stranger-client' });
    expect(unapproved.status).toBe(400);
    expect(store.unlockGrants()).toHaveLength(0);

    const empty = await request(app)
      .post('/manager/bulk-unlock')
      .set('Cookie', cookie)
      .type('form')
      .send({ csrf, action: 'unlock', duration: '60' });
    expect(empty.status).toBe(400);
  });

  it('formats durations in Spanish cleanly', () => {
    expect(formatDurationEs(30)).toBe('30 min');
    expect(formatDurationEs(60)).toBe('1 hora');
    expect(formatDurationEs(240)).toBe('4 horas');
    expect(formatDurationEs(1440)).toBe('1 día');
    expect(formatDurationEs(10_080)).toBe('7 días');
    expect(formatDurationEs(90)).toBe('1 h 30 min');
  });
});
