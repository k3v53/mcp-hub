import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import express from 'express';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import { OperatorFactors } from '../src/auth/factors.js';
import { readSignedPayload, signPayload } from '../src/auth/signed-token.js';
import { SESSION_COOKIE } from '../src/auth/session.js';
import { AuthStore } from '../src/auth/store.js';
import type { ConfigWatcher, HubConfig, RemoteServerConfig } from '../src/config.js';
import { createManagerRoutes } from '../src/manager/routes.js';
import type { ManagedServer, Supervisor, UpstreamAuthRegistry } from '../src/supervisor.js';
import { UpstreamAuth } from '../src/upstream/auth.js';
import { createUpstreamRoutes } from '../src/upstream/routes.js';
import type { UpstreamState } from '../src/upstream/routes.js';

const ORIGIN = 'http://localhost:3000';
const PASSWORD = 'manager-upstreams-password';
const nowSec = () => Math.floor(Date.now() / 1000);

function remoteOAuth(url: string, scopes = ['read']): RemoteServerConfig {
  return {
    kind: 'remote',
    url,
    transport: 'http',
    headers: {},
    oauth: {
      mode: 'static',
      grant: 'authorization_code',
      clientId: 'hub-client',
      clientAuth: 'none',
      scopes
    }
  };
}

function cookiePair(setCookie: string[] | string | undefined, name = SESSION_COOKIE): string {
  const list = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
  const match = list.find(entry => entry.startsWith(`${name}=`));
  if (!match) throw new Error(`missing cookie ${name}`);
  return match.split(';')[0];
}

function extractCsrf(html: string): string {
  const match = /name="csrf" value="([^"]+)"/.exec(html);
  if (!match) throw new Error('missing csrf input');
  return match[1];
}

function fakeManaged(name: string, initial: Partial<ManagedServer>): ManagedServer {
  return {
    name,
    state: 'up',
    onDemand: false,
    lastError: undefined,
    wake: vi.fn(async () => {}),
    sleep: vi.fn(async () => {}),
    reauthorize: vi.fn(() => {}),
    ...initial
  } as unknown as ManagedServer;
}

describe('/manager/upstreams and /upstream/callback (T2)', () => {
  let dir: string;
  let store: AuthStore;
  let app: express.Express;
  let serversMap: Map<string, ManagedServer>;
  let authMap: Map<string, UpstreamAuth>;
  let config: HubConfig;
  let warnSpy: ReturnType<typeof vi.spyOn>;
  let errSpy: ReturnType<typeof vi.spyOn>;

  beforeAll(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-hub-manager-upstreams-'));
    store = new AuthStore(path.join(dir, 'data'));
    store.rememberExternalUrl(ORIGIN);

    config = new Map([
      ['alpha', remoteOAuth('https://alpha.example/mcp')],
      ['beta', remoteOAuth('https://beta.example/mcp')],
      ['gamma', remoteOAuth('https://gamma.example/mcp')],
      ['delta', remoteOAuth('https://delta.example/mcp')],
      ['local', { kind: 'stdio', command: 'node', args: [], env: {} }]
    ]);

    const watcher = { current: config } as unknown as ConfigWatcher;

    serversMap = new Map([
      ['alpha', fakeManaged('alpha', { state: 'unauthorized', onDemand: true })],
      ['beta', fakeManaged('beta', { state: 'sleeping', onDemand: true, lastError: 'idle timeout' })],
      ['gamma', fakeManaged('gamma', { state: 'up', onDemand: false })],
      ['delta', fakeManaged('delta', { state: 'down', onDemand: true, lastError: 'boom\r\ninjected' })],
      ['local', fakeManaged('local', { state: 'up', onDemand: true })]
    ]);

    const supervisor = {
      servers: serversMap,
      get: (name: string) => serversMap.get(name)
    } as unknown as Supervisor;

    authMap = new Map();
    for (const [name, cfg] of config) {
      if (cfg.kind === 'remote' && cfg.oauth) {
        authMap.set(name, new UpstreamAuth(name, cfg, store, ORIGIN));
      }
    }

    const upstreamAuth = {
      get: (name: string) => authMap.get(name)
    } as unknown as UpstreamAuthRegistry;

    const factors = new OperatorFactors({ password: PASSWORD, twoFactor: 'off' });

    app = express();
    app.use('/manager', createManagerRoutes({ store, factors, supervisor, watcher, externalUrl: ORIGIN, upstreamAuth, sessionScope: '' }));
    app.use('/', createUpstreamRoutes({ store, registry: upstreamAuth, supervisor, watcher, externalUrl: ORIGIN, sessionScope: '' }));
  });

  beforeEach(() => {
    warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.restoreAllMocks();
    warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    warnSpy.mockRestore();
    errSpy.mockRestore();
  });

  afterAll(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  async function loginSession(): Promise<{ cookie: string; csrf: string }> {
    const res = await request(app).post('/manager/login').type('form').send({ password: PASSWORD });
    expect(res.status).toBe(303);
    const cookie = cookiePair(res.headers['set-cookie']);
    const page = await request(app).get('/manager/upstreams').set('Cookie', cookie);
    expect(page.status).toBe(200);
    return { cookie, csrf: extractCsrf(page.text) };
  }

  it('lists authorized, expired, login_required, stale states, pending logins and server lifecycle controls', async () => {
    const alphaAuth = authMap.get('alpha')!;
    const betaAuth = authMap.get('beta')!;
    const deltaAuth = authMap.get('delta')!;

    store.updateUpstreamCredentials('alpha', () => ({
      fingerprint: alphaAuth.fingerprint,
      clientId: 'hub-client',
      tokens: { access_token: 'tok-alpha', refresh_token: 'ref-alpha', token_type: 'Bearer' },
      accessTokenValidUntil: nowSec() + 3600,
      obtainedAt: nowSec()
    }));

    store.updateUpstreamCredentials('beta', () => ({
      fingerprint: betaAuth.fingerprint,
      clientId: 'hub-client',
      tokens: { access_token: 'tok-beta', token_type: 'Bearer' },
      accessTokenValidUntil: nowSec() - 60,
      obtainedAt: nowSec() - 3600
    }));

    // gamma has no credentials => login_required
    store.forgetUpstreamCredentials('gamma');

    // delta has credentials with an outdated fingerprint => stale
    store.updateUpstreamCredentials('delta', () => ({
      fingerprint: 'old-fingerprint-that-does-not-match',
      clientId: 'old-client',
      tokens: { access_token: 'tok-delta', token_type: 'Bearer' },
      obtainedAt: nowSec() - 7200
    }));
    expect(deltaAuth.fingerprint).not.toBe('old-fingerprint-that-does-not-match');

    store.saveUpstreamLogin('pending-state-gamma', {
      serverName: 'gamma',
      codeVerifier: 'ver',
      authorizationServerUrl: 'https://as.example/',
      expiresAt: nowSec() + 300
    });

    const { cookie } = await loginSession();
    const res = await request(app).get('/manager/upstreams').set('Cookie', cookie);
    expect(res.status).toBe(200);
    expect(res.text).toContain('Autorizado');
    expect(res.text).toContain('Vencido');
    expect(res.text).toContain('Requiere login');
    expect(res.text).toContain('Configuración cambiada');
    expect(res.text).toContain('Login pendiente');
    expect(res.text).toContain('Reautenticar');
    expect(res.text).toContain('Conectar');
    expect(res.text).toContain('Wake');
    expect(res.text).toContain('Sleep');
    expect(res.text).toContain('Siempre activo');
    // Tokens must never appear in HTML
    expect(res.text).not.toContain('tok-alpha');
    expect(res.text).not.toContain('ref-alpha');
    expect(res.text).not.toContain('tok-beta');
    expect(res.text).not.toContain('tok-delta');
    // Control chars from lastError are stripped
    expect(res.text).not.toContain('boom\r\ninjected');
  });

  it('requires CSRF on upstream and server lifecycle POST actions', async () => {
    const { cookie } = await loginSession();
    for (const p of [
      '/manager/upstreams/alpha/login',
      '/manager/upstreams/alpha/refresh',
      '/manager/upstreams/alpha/logout',
      '/manager/servers/beta/wake',
      '/manager/servers/beta/sleep'
    ]) {
      const res = await request(app).post(p).set('Cookie', cookie).type('form').send({});
      expect(res.status).toBe(403);
    }
  });

  it('starts OAuth login from /manager with from:manager in signed state and redirects 303 to authorizationUrl', async () => {
    const { cookie, csrf } = await loginSession();
    const gammaAuth = authMap.get('gamma')!;
    const startSpy = vi.spyOn(gammaAuth, 'startLogin').mockImplementation(async (state: string) => ({
      authorizationUrl: `https://as.example/authorize?state=${encodeURIComponent(state)}`,
      login: {
        serverName: 'gamma',
        codeVerifier: 'verifier-123',
        authorizationServerUrl: 'https://as.example/'
      }
    }));

    const res = await request(app).post('/manager/upstreams/gamma/login').set('Cookie', cookie).type('form').send({ csrf });
    expect(res.status).toBe(303);
    expect(res.headers.location).toMatch(/^https:\/\/as\.example\/authorize\?state=/);

    const state = new URL(res.headers.location).searchParams.get('state')!;
    const decoded = readSignedPayload<UpstreamState>(state, store.cookieSecret);
    expect(decoded).toMatchObject({ n: 'gamma', from: 'manager' });
    expect(startSpy).toHaveBeenCalledTimes(1);
  });

  it('redirects /upstream/callback back to /manager/upstreams on success and error when from:manager, while preserving CLI HTML', async () => {
    const { cookie } = await loginSession();
    const alphaAuth = authMap.get('alpha')!;
    const finishSpy = vi.spyOn(alphaAuth, 'finishLogin').mockResolvedValue(undefined);
    const alphaManaged = serversMap.get('alpha')!;
    (alphaManaged.reauthorize as ReturnType<typeof vi.fn>).mockClear();

    // Manager-initiated success
    const mgrState = signPayload<UpstreamState>({ n: 'alpha', exp: Date.now() + 60_000, from: 'manager' }, store.cookieSecret);
    store.saveUpstreamLogin(mgrState, {
      serverName: 'alpha',
      codeVerifier: 'v1',
      authorizationServerUrl: 'https://as.example/',
      expiresAt: nowSec() + 60
    });
    const okRes = await request(app).get('/upstream/callback').query({ state: mgrState, code: 'abc' }).set('Cookie', cookie);
    expect(okRes.status).toBe(303);
    expect(okRes.headers.location).toBe('/manager/upstreams?ok=alpha');
    expect(finishSpy).toHaveBeenCalledTimes(1);
    expect(alphaManaged.reauthorize).toHaveBeenCalledTimes(1);

    // Banner renders cleanly
    const bannerPage = await request(app).get('/manager/upstreams?ok=alpha').set('Cookie', cookie);
    expect(bannerPage.status).toBe(200);
    expect(bannerPage.text).toContain('alpha autorizado correctamente.');

    // Manager-initiated upstream error
    const errState = signPayload<UpstreamState>({ n: 'alpha', exp: Date.now() + 60_000, from: 'manager' }, store.cookieSecret);
    store.saveUpstreamLogin(errState, {
      serverName: 'alpha',
      codeVerifier: 'v2',
      authorizationServerUrl: 'https://as.example/',
      expiresAt: nowSec() + 60
    });
    const errRes = await request(app).get('/upstream/callback').query({ state: errState, error: 'access_denied' }).set('Cookie', cookie);
    expect(errRes.status).toBe(303);
    expect(errRes.headers.location).toBe('/manager/upstreams?err=access_denied&server=alpha');

    // Manager-initiated exchange failure does not leak raw message
    finishSpy.mockRejectedValueOnce(new Error('secret-upstream-token-leak'));
    const failState = signPayload<UpstreamState>({ n: 'alpha', exp: Date.now() + 60_000, from: 'manager' }, store.cookieSecret);
    store.saveUpstreamLogin(failState, {
      serverName: 'alpha',
      codeVerifier: 'v3',
      authorizationServerUrl: 'https://as.example/',
      expiresAt: nowSec() + 60
    });
    const failRes = await request(app).get('/upstream/callback').query({ state: failState, code: 'bad' }).set('Cookie', cookie);
    expect(failRes.status).toBe(303);
    expect(failRes.headers.location).toBe('/manager/upstreams?err=exchange_failed&server=alpha');
    const failPage = await request(app).get(failRes.headers.location).set('Cookie', cookie);
    expect(failPage.text).not.toContain('secret-upstream-token-leak');

    // CLI-initiated flow keeps returning 200 HTML
    const cliState = signPayload<UpstreamState>({ n: 'alpha', exp: Date.now() + 60_000 }, store.cookieSecret);
    store.saveUpstreamLogin(cliState, {
      serverName: 'alpha',
      codeVerifier: 'v4',
      authorizationServerUrl: 'https://as.example/',
      expiresAt: nowSec() + 60
    });
    const cliRes = await request(app).get('/upstream/callback').query({ state: cliState, code: 'cli-code' }).set('Cookie', cookie);
    expect(cliRes.status).toBe(200);
    expect(cliRes.text).toContain('Upstream authorized');
  });

  it('refreshes and logs out upstream credentials safely', async () => {
    const { cookie, csrf } = await loginSession();
    const alphaAuth = authMap.get('alpha')!;
    const alphaManaged = serversMap.get('alpha')!;
    (alphaManaged.reauthorize as ReturnType<typeof vi.fn>).mockClear();

    const prepSpy = vi.spyOn(alphaAuth, 'prepare').mockResolvedValue(undefined);
    const refreshOk = await request(app).post('/manager/upstreams/alpha/refresh').set('Cookie', cookie).type('form').send({ csrf });
    expect(refreshOk.status).toBe(303);
    expect(refreshOk.headers.location).toBe('/manager/upstreams?ok=alpha&action=refresh');
    expect(prepSpy).toHaveBeenCalledWith({ force: true });
    expect(alphaManaged.reauthorize).toHaveBeenCalledTimes(1);

    prepSpy.mockRejectedValueOnce(new Error('raw-refresh-secret-error'));
    const refreshFail = await request(app).post('/manager/upstreams/alpha/refresh').set('Cookie', cookie).type('form').send({ csrf });
    expect(refreshFail.status).toBe(303);
    expect(refreshFail.headers.location).toBe('/manager/upstreams?err=refresh_failed&server=alpha');

    const revokeSpy = vi.spyOn(alphaAuth, 'revokeRemotely').mockResolvedValue([]);
    const logoutOk = await request(app).post('/manager/upstreams/alpha/logout').set('Cookie', cookie).type('form').send({ csrf });
    expect(logoutOk.status).toBe(303);
    expect(logoutOk.headers.location).toBe('/manager/upstreams?ok=alpha&action=logout');
    expect(revokeSpy).toHaveBeenCalledTimes(1);
    expect(store.listUpstreamCredentials().alpha).toBeUndefined();

    // Partial remote revoke still clears local credentials and shows warning
    const betaRevoke = vi.spyOn(authMap.get('beta')!, 'revokeRemotely').mockResolvedValueOnce(['token revocation failed: timeout']);
    const logoutBetaWarn = await request(app).post('/manager/upstreams/beta/logout').set('Cookie', cookie).type('form').send({ csrf });
    expect(logoutBetaWarn.status).toBe(303);
    expect(logoutBetaWarn.headers.location).toBe('/manager/upstreams?ok=beta&action=logout&warn=revoke_partial');
    expect(betaRevoke).toHaveBeenCalledTimes(1);
  });

  it('handles Wake/Sleep lifecycle routes for on-demand servers', async () => {
    const { cookie, csrf } = await loginSession();
    const beta = serversMap.get('beta')!;
    const gamma = serversMap.get('gamma')!;

    const wakeOk = await request(app).post('/manager/servers/beta/wake').set('Cookie', cookie).type('form').send({ csrf });
    expect(wakeOk.status).toBe(303);
    expect(wakeOk.headers.location).toBe('/manager/upstreams?ok=beta&action=wake');
    expect(beta.wake).toHaveBeenCalledTimes(1);

    const sleepOk = await request(app).post('/manager/servers/beta/sleep').set('Cookie', cookie).type('form').send({ csrf });
    expect(sleepOk.status).toBe(303);
    expect(sleepOk.headers.location).toBe('/manager/upstreams?ok=beta&action=sleep');
    expect(beta.sleep).toHaveBeenCalledTimes(1);

    const nonOnDemand = await request(app).post('/manager/servers/gamma/sleep').set('Cookie', cookie).type('form').send({ csrf });
    expect(nonOnDemand.status).toBe(303);
    expect(nonOnDemand.headers.location).toBe('/manager/upstreams?err=not_on_demand&server=gamma');
    expect(gamma.sleep).not.toHaveBeenCalled();

    const missing = await request(app).post('/manager/servers/does-not-exist/wake').set('Cookie', cookie).type('form').send({ csrf });
    expect(missing.status).toBe(404);
  });
});
