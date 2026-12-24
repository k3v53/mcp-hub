import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import type { OAuthClientInformationFull } from '@modelcontextprotocol/server';
import express from 'express';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { OperatorFactors } from '../src/auth/factors.js';
import { AuthStore } from '../src/auth/store.js';
import { ConfigWatcher } from '../src/config.js';
import { ClientActivityLog, MAX_EVENTS_PER_CLIENT, summarizeUserAgent } from '../src/manager/activity.js';
import { createClientsRouter } from '../src/manager/clients.js';
import { createManagerRoutes } from '../src/manager/routes.js';
import { createTokensRouter } from '../src/manager/tokens.js';
import type { Supervisor } from '../src/supervisor.js';

const ORIGIN = 'http://localhost:3000';
const PASSWORD = 'clients-test-password';
const CIMD_ID = 'https://claude.ai/oauth/mcp-client.json';

function makeClient(id: string, name: string, redirectUri = 'https://client.example/cb'): OAuthClientInformationFull {
  return {
    client_id: id,
    client_id_issued_at: Math.floor(Date.now() / 1000),
    client_name: name,
    redirect_uris: [redirectUri],
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    token_endpoint_auth_method: 'none'
  };
}

function cookiePair(setCookie: string[] | string | undefined): string {
  const list = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
  if (list.length === 0) throw new Error('missing Set-Cookie header');
  return list[0].split(';')[0];
}

function extractCsrf(html: string): string {
  const match = /name="csrf" value="([^"]+)"/.exec(html);
  if (!match) throw new Error('missing csrf input');
  return match[1];
}

describe('AuthStore clientAliases & lifecycle helpers', () => {
  let dir: string;
  let store: AuthStore;

  beforeAll(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-hub-store-aliases-'));
    store = new AuthStore(dir, { maxClients: 100, pendingTtlSeconds: 60, inactiveSeconds: 120 });
  });

  afterAll(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('resolves display names with priority alias > client_name > approval.clientName > clientId', () => {
    const dcrId = 'dcr-priority';
    expect(store.resolveClientDisplayName(dcrId)).toBe(dcrId);

    store.saveApproval(dcrId, 'https://client.example/cb', 'Approval Name');
    expect(store.resolveClientDisplayName(dcrId)).toBe('Approval Name');

    store.addClient(makeClient(dcrId, 'OAuth Client Name'));
    expect(store.resolveClientDisplayName(dcrId)).toBe('OAuth Client Name');

    store.setClientAlias(dcrId, '  Mi Conector  ');
    expect(store.getClientAlias(dcrId)).toBe('Mi Conector');
    expect(store.resolveClientDisplayName(dcrId)).toBe('Mi Conector');

    // RFC 7592 update must preserve the operator alias.
    store.updateClient(makeClient(dcrId, 'Renamed By Upstream'));
    expect(store.getClient(dcrId)?.client_name).toBe('Renamed By Upstream');
    expect(store.resolveClientDisplayName(dcrId)).toBe('Mi Conector');

    // Clearing the alias falls back to client_name.
    store.setClientAlias(dcrId, '   ');
    expect(store.getClientAlias(dcrId)).toBeUndefined();
    expect(store.resolveClientDisplayName(dcrId)).toBe('Renamed By Upstream');
  });

  it('supports aliases on CIMD clients, keeps them on revoke, and removes them on delete', () => {
    store.saveApproval(CIMD_ID, 'https://claude.ai/cb', 'Claude');
    store.setClientAlias(CIMD_ID, 'Claude Trabajo');
    expect(store.resolveClientDisplayName(CIMD_ID)).toBe('Claude Trabajo');

    // Persists across reload in another AuthStore instance.
    const reloaded = new AuthStore(dir);
    expect(reloaded.getClientAlias(CIMD_ID)).toBe('Claude Trabajo');

    store.revokeClientAccess(CIMD_ID);
    expect(store.getClientAlias(CIMD_ID)).toBe('Claude Trabajo');

    store.deleteClient(CIMD_ID);
    expect(store.getClientAlias(CIMD_ID)).toBeUndefined();
  });

  it('lists client lifecycles and counts live artifacts excluding revoked/consumed/expired', () => {
    const id = 'dcr-artifacts';
    store.addClient(makeClient(id, 'Artifacts Client'));
    const now = Math.floor(Date.now() / 1000);
    const lifecycles = store.listClientLifecycles();
    expect(lifecycles[id]?.lastActiveAt).toBeGreaterThan(0);

    store.oidcUpsert('RefreshToken', 'rt-live', { clientId: id, iat: now }, 3600);
    store.oidcUpsert('RefreshToken', 'rt-consumed', { clientId: id, iat: now }, 3600);
    store.oidcConsume('RefreshToken', 'rt-consumed');
    store.oidcUpsert('Grant', 'gr-live', { clientId: id, iat: now }, 3600);
    store.oidcUpsert('AccessToken', 'at-live', { clientId: id, iat: now }, 3600);
    store.oidcUpsert('AccessToken', 'at-expired', { clientId: id, iat: now - 100 }, -10);

    expect(store.countActiveClientArtifacts(id, now)).toEqual({
      refreshTokens: 1,
      grants: 1,
      accessTokens: 1
    });
  });
});

describe('ClientActivityLog (in-memory ring buffer)', () => {
  it('retains only the last 50 events per client newest-first and sanitizes fields', () => {
    const log = new ClientActivityLog();
    for (let i = 1; i <= MAX_EVENTS_PER_CLIENT + 10; i++) {
      log.record('client-a', {
        timestamp: 1000 + i,
        type: 'mcp_call',
        resource: `srv-${i}`,
        outcome: i % 2 === 0 ? 'ok' : 'denied',
        ip: '10.0.0.1',
        userAgent: `Agent/${i}\r\nInjected`
      });
    }

    const events = log.list('client-a');
    expect(events).toHaveLength(MAX_EVENTS_PER_CLIENT);
    expect(events[0].resource).toBe(`srv-${MAX_EVENTS_PER_CLIENT + 10}`);
    expect(events[events.length - 1].resource).toBe('srv-11');
    expect(events[0].userAgent).not.toContain('\n');
    expect(log.latest('client-a')?.resource).toBe(`srv-${MAX_EVENTS_PER_CLIENT + 10}`);
    expect(summarizeUserAgent('x'.repeat(120))?.length).toBeLessThanOrEqual(80);
  });

  it('evicts the least-recently-updated client when over maxClients', () => {
    const log = new ClientActivityLog(5, 2);
    log.record('c1', { type: 'auth', outcome: 'ok' });
    log.record('c2', { type: 'auth', outcome: 'ok' });
    log.record('c1', { type: 'token', outcome: 'ok' }); // refreshes c1
    log.record('c3', { type: 'auth', outcome: 'ok' }); // should evict c2

    expect(log.size).toBe(2);
    expect(log.list('c2')).toEqual([]);
    expect(log.list('c1')).toHaveLength(2);
    expect(log.list('c3')).toHaveLength(1);
  });
});

describe('/manager/clients & /manager/tokens routes', () => {
  let dir: string;
  let store: AuthStore;
  let watcher: ConfigWatcher;
  let activity: ClientActivityLog;
  let app: express.Express;
  let cookie: string;

  beforeAll(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-hub-manager-clients-'));
    const configPath = path.join(dir, 'mcp.json');
    fs.writeFileSync(
      configPath,
      JSON.stringify({
        mcpServers: {
          alpha: { command: process.execPath, args: ['-e', ''] }
        }
      })
    );
    store = new AuthStore(path.join(dir, 'data'), { maxClients: 100, pendingTtlSeconds: 60, inactiveSeconds: 120 });
    watcher = {
      current: new Map([['alpha', { kind: 'stdio', command: process.execPath, args: ['-e', ''] }]]),
      stop: () => {}
    } as unknown as ConfigWatcher;
    activity = new ClientActivityLog();

    const supervisor = {
      servers: new Map(),
      get: () => undefined
    } as unknown as Supervisor;

    const factors = new OperatorFactors({ password: PASSWORD }, store);
    app = express();
    app.use(
      '/manager',
      createManagerRoutes({
        store,
        factors,
        supervisor,
        watcher,
        externalUrl: ORIGIN,
        clientsRouter: createClientsRouter({ store, activity }),
        tokensRouter: createTokensRouter({ store, watcher, externalUrl: ORIGIN })
      })
    );

    // Seed DCR, Static, and CIMD clients.
    store.addClient(makeClient('dcr-1', 'DCR App'));
    store.saveApproval('dcr-1', 'https://client.example/cb', 'DCR App', ['http://localhost:3000/alpha/mcp']);
    store.oidcUpsert('RefreshToken', 'rt-dcr-1', { clientId: 'dcr-1', iat: Math.floor(Date.now() / 1000) }, 3600);
    store.addUnlockGrant({
      server: 'alpha',
      clientId: 'dcr-1',
      kind: 'window',
      grantedAt: Date.now(),
      expiresAt: Date.now() + 60_000,
      by: 'page'
    });

    store.addClient(makeClient('static-1', 'Static App'), undefined, { operatorManaged: true });
    store.saveApproval('static-1', 'https://static.example/cb', 'Static App');

    store.saveApproval(CIMD_ID, 'https://claude.ai/cb', 'Claude Desktop', ['http://localhost:3000/hub']);
    activity.record(CIMD_ID, { type: 'mcp_call', resource: 'alpha', outcome: 'ok', ip: '127.0.0.1', userAgent: 'Claude/1.0' });

    const login = await request(app).post('/manager/login').type('form').send({ password: PASSWORD });
    expect(login.status).toBe(303);
    cookie = cookiePair(login.headers['set-cookie']);
  });

  afterAll(() => {
    watcher.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('lists DCR, Static and CIMD clients and supports renaming including CIMD', async () => {
    const listRes = await request(app).get('/manager/clients').set('Cookie', cookie);
    expect(listRes.status).toBe(200);
    expect(listRes.text).toContain('DCR App');
    expect(listRes.text).toContain('Static App');
    expect(listRes.text).toContain('Claude Desktop');
    expect(listRes.text).toContain('CIMD');
    expect(listRes.text).toContain('Static');
    expect(listRes.text).toContain('DCR');

    const csrf = extractCsrf(listRes.text);
    const encodedCimd = encodeURIComponent(CIMD_ID);

    const renameRes = await request(app)
      .post(`/manager/clients/${encodedCimd}/rename`)
      .set('Cookie', cookie)
      .type('form')
      .send({ csrf, alias: 'Claude Personal' });
    expect(renameRes.status).toBe(303);
    expect(store.getClientAlias(CIMD_ID)).toBe('Claude Personal');

    const detailRes = await request(app).get(`/manager/clients/${encodedCimd}`).set('Cookie', cookie);
    expect(detailRes.status).toBe(200);
    expect(detailRes.text).toContain('Claude Personal');
    expect(detailRes.text).toContain('Claude/1.0');
    expect(detailRes.text).toContain(`/manager/bulk-unlock?client=${encodedCimd}`);
  });

  it('enforces CSRF on POST actions', async () => {
    const res = await request(app)
      .post('/manager/clients/dcr-1/rename')
      .set('Cookie', cookie)
      .type('form')
      .send({ alias: 'No CSRF' });
    expect(res.status).toBe(403);
  });

  it('revokes a client (invalidating refresh tokens, revokedBefore and unlocks while keeping registration) and deletes another', async () => {
    const page = await request(app).get('/manager/clients/dcr-1').set('Cookie', cookie);
    const csrf = extractCsrf(page.text);

    const revokeRes = await request(app)
      .post('/manager/clients/dcr-1/revoke')
      .set('Cookie', cookie)
      .type('form')
      .send({ csrf });
    expect(revokeRes.status).toBe(303);
    expect(store.getClient('dcr-1')).toBeDefined();
    expect(store.getApproval('dcr-1')).toBeUndefined();
    expect(store.getRevokedBefore('dcr-1')).toBeGreaterThan(0);
    expect(store.unlockGrants().filter(g => g.clientId === 'dcr-1')).toHaveLength(0);

    const deleteRes = await request(app)
      .post('/manager/clients/static-1/delete')
      .set('Cookie', cookie)
      .type('form')
      .send({ csrf });
    expect(deleteRes.status).toBe(303);
    expect(store.getClient('static-1')).toBeUndefined();
    expect(store.getApproval('static-1')).toBeUndefined();
  });

  it('prunes expired pending registrations via POST /manager/clients/prune', async () => {
    // Seed a pending registration and age its lastActiveAt past pendingTtlSeconds (60s).
    store.addClient(makeClient('stale-pending', 'Stale Pending'));
    const statePath = path.join(dir, 'data', 'state.json');
    const raw = JSON.parse(fs.readFileSync(statePath, 'utf8'));
    raw.clientLifecycle['stale-pending'].lastActiveAt = Math.floor(Date.now() / 1000) - 3600;
    const tmpPath = `${statePath}.test-tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(raw, null, 2));
    fs.renameSync(tmpPath, statePath);

    const page = await request(app).get('/manager/clients').set('Cookie', cookie);
    const csrf = extractCsrf(page.text);
    const pruneRes = await request(app)
      .post('/manager/clients/prune')
      .set('Cookie', cookie)
      .type('form')
      .send({ csrf });
    expect(pruneRes.status).toBe(303);
    expect(store.getClient('stale-pending')).toBeUndefined();
  });

  it('creates, shows once, rejects invalid input, and revokes API tokens', async () => {
    const listPage = await request(app).get('/manager/tokens').set('Cookie', cookie);
    expect(listPage.status).toBe(200);
    expect(listPage.text).toContain('alpha (/alpha/mcp)');
    const csrf = extractCsrf(listPage.text);

    const badDays = await request(app)
      .post('/manager/tokens')
      .set('Cookie', cookie)
      .type('form')
      .send({ csrf, resource: 'hub', days: '0', label: 'Bad' });
    expect(badDays.status).toBe(400);

    const badResource = await request(app)
      .post('/manager/tokens')
      .set('Cookie', cookie)
      .type('form')
      .send({ csrf, resource: '../evil', days: '30', label: 'Bad' });
    expect(badResource.status).toBe(400);

    const createRes = await request(app)
      .post('/manager/tokens')
      .set('Cookie', cookie)
      .type('form')
      .send({ csrf, resource: 'alpha', days: '30', label: 'CI Bot' });
    expect(createRes.status).toBe(201);
    expect(createRes.text).toContain('CI Bot');
    expect(createRes.text).toContain('Se muestra una sola vez');

    const tokens = Object.entries(store.listApiTokens());
    expect(tokens).toHaveLength(1);
    const [tokenId] = tokens[0];
    const jwtMatch = /<pre[^>]*><code>([^<]+)<\/code><\/pre>/.exec(createRes.text);
    expect(jwtMatch?.[1].split('.').length).toBe(3);
    const mintedJwt = jwtMatch![1];

    // Reloading the list must NOT show the JWT again.
    const afterList = await request(app).get('/manager/tokens').set('Cookie', cookie);
    expect(afterList.status).toBe(200);
    expect(afterList.text).toContain('CI Bot');
    expect(afterList.text).not.toContain(mintedJwt);

    const revokeRes = await request(app)
      .post(`/manager/tokens/${encodeURIComponent(tokenId)}/revoke`)
      .set('Cookie', cookie)
      .type('form')
      .send({ csrf });
    expect(revokeRes.status).toBe(303);
    expect(store.listApiTokens()).toEqual({});
  });
});
