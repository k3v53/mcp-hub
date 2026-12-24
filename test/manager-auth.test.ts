import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import request from 'supertest';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import { readSessionCookie, SESSION_COOKIE, sessionCookieName } from '../src/auth/session.js';
import { base32Encode } from '../src/auth/totp.js';
import { createHub } from '../src/index.js';
import { safeManagerNext } from '../src/manager/routes.js';
import { totpCode } from './auth-flow.js';

const EVERYTHING = path.resolve('node_modules/@modelcontextprotocol/server-everything/dist/index.js');
const ORIGIN = 'http://localhost:3000';
const HTTPS_ORIGIN = 'https://hub.example.test';
const PASSWORD = 'manager-test-password';
const SECRET = base32Encode(Buffer.from('manager-auth-test-key'));

type Hub = Awaited<ReturnType<typeof createHub>>;

function extractCookie(setCookie: string[] | string | undefined, name: string): string | undefined {
  const list = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
  return list.find(entry => entry.startsWith(`${name}=`));
}

function cookiePair(setCookieLine: string): string {
  return setCookieLine.split(';')[0];
}

function extractCsrf(html: string): string {
  const match = /name="csrf" value="([^"]+)"/.exec(html);
  if (!match) throw new Error('missing csrf input');
  return match[1];
}

describe('safeManagerNext', () => {
  it('allows internal /manager paths and rejects external or ambiguous targets', () => {
    expect(safeManagerNext('/manager')).toBe('/manager');
    expect(safeManagerNext('/manager/upstreams')).toBe('/manager/upstreams');
    expect(safeManagerNext('/manager/bulk-unlock?client=abc')).toBe('/manager/bulk-unlock?client=abc');
    expect(safeManagerNext('https://evil.example/manager')).toBe('/manager');
    expect(safeManagerNext('//evil.example/manager')).toBe('/manager');
    expect(safeManagerNext('/manager\\evil')).toBe('/manager');
    expect(safeManagerNext('/manager\r\nSet-Cookie: a=1')).toBe('/manager');
    expect(safeManagerNext('/manager-evil')).toBe('/manager');
    expect(safeManagerNext('/unlock')).toBe('/manager');
    expect(safeManagerNext(undefined)).toBe('/manager');
  });
});

describe('/manager auth, session cookie, CSRF and layout', () => {
  let dir: string;
  let hub: Hub;
  let warn: ReturnType<typeof vi.spyOn>;
  const app = () => hub.app as Parameters<typeof request>[0];

  let clock = Date.UTC(2026, 11, 24, 15, 0, 15);
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'] });
    clock += 120_000;
    vi.setSystemTime(clock);
    warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
  });
  afterEach(() => {
    warn.mockRestore();
    vi.useRealTimers();
  });

  beforeAll(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-hub-manager-auth-'));
    const configPath = path.join(dir, 'mcp.json');
    fs.writeFileSync(
      configPath,
      JSON.stringify({
        mcpServers: {
          box: { command: process.execPath, args: [EVERYTHING], unlock: { tools: ['get-sum'], maxMinutes: 60 } }
        }
      })
    );
    hub = await createHub({
      externalUrl: ORIGIN,
      configPath,
      dataPath: path.join(dir, 'data'),
      password: PASSWORD,
      twoFactor: 'totp',
      totpSecret: SECRET,
      idleTimeoutMinutes: 0
    });
    hub.store.saveApproval('client-1', 'https://client.example/cb', 'Test Client', ['http://localhost:3000/box/mcp']);
    hub.store.addUnlockGrant({
      server: 'box',
      clientId: 'client-1',
      kind: 'window',
      grantedAt: clock,
      expiresAt: clock + 30 * 60_000,
      by: 'page'
    });
    await hub.supervisor.waitUntilSettled();
  }, 30_000);

  afterAll(async () => {
    hub?.stopMaintenance();
    hub?.watcher.stop();
    await hub?.supervisor.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const signIn = (fields: Record<string, string>) => request(app()).post('/manager/login').type('form').send(fields);

  it('redirects unauthenticated GET /manager and sub-routes to /manager/login with security headers', async () => {
    const res = await request(app()).get('/manager');
    expect(res.status).toBe(303);
    expect(res.headers.location).toBe('/manager/login?next=%2Fmanager');
    expect(res.headers['cache-control']).toContain('no-store');
    expect(res.headers['x-frame-options']).toBe('DENY');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['referrer-policy']).toBe('no-referrer');
    expect(res.headers['content-security-policy']).toContain("frame-ancestors 'none'");

    const sub = await request(app()).get('/manager/upstreams');
    expect(sub.status).toBe(303);
    expect(sub.headers.location).toBe('/manager/login?next=%2Fmanager%2Fupstreams');

    const login = await request(app()).get('/manager/login?next=%2Fmanager%2Fclients');
    expect(login.status).toBe(200);
    expect(login.text).not.toMatch(/<script/i);
    expect(login.text).toContain('autocomplete="current-password"');
    expect(login.text).toContain('autocomplete="one-time-code"');
    expect(login.text).toContain('value="/manager/clients"');
  });

  it('rejects wrong password, wrong TOTP code and replayed TOTP code', async () => {
    const badPass = await signIn({ password: 'wrong', code: totpCode(SECRET) });
    expect(badPass.status).toBe(401);
    expect(badPass.headers['set-cookie']).toBeUndefined();

    const badCode = await signIn({ password: PASSWORD, code: '000000' });
    expect(badCode.status).toBe(401);
    expect(badCode.headers['set-cookie']).toBeUndefined();

    const code = totpCode(SECRET);
    const first = await signIn({ password: PASSWORD, code });
    expect(first.status).toBe(303);

    const replay = await signIn({ password: PASSWORD, code });
    expect(replay.status).toBe(401);
    expect(replay.text).toContain('ya fue usado');
  });

  it('sets a valid session cookie accepted by readSessionCookie, renders overview & mount points, enforces CSRF and logs out', async () => {
    const login = await signIn({ password: PASSWORD, code: totpCode(SECRET), next: '/manager' });
    expect(login.status).toBe(303);
    expect(login.headers.location).toBe('/manager');

    const setCookie = extractCookie(login.headers['set-cookie'], SESSION_COOKIE);
    expect(setCookie).toBeDefined();
    expect(setCookie).toMatch(/HttpOnly/i);
    expect(setCookie).toMatch(/SameSite=Lax/i);
    expect(setCookie).toMatch(/Path=\//i);
    expect(setCookie).toMatch(/Max-Age=1800/i);

    const cookie = cookiePair(setCookie!);
    expect(readSessionCookie(cookie, hub.store.cookieSecret, false, 'totp')).toBeDefined();

    const dashboard = await request(app()).get('/manager').set('Cookie', cookie);
    expect(dashboard.status).toBe(200);
    expect(dashboard.text).not.toMatch(/<script/i);
    expect(dashboard.text).toContain('Servidores &amp; Upstreams');
    expect(dashboard.text).toContain('Clientes');
    expect(dashboard.text).toContain('API Tokens');
    expect(dashboard.text).toContain('Unlocks en masa');
    expect(dashboard.text).toContain('href="/unlock"');

    const csrf = extractCsrf(dashboard.text);

    for (const subPath of ['/manager/upstreams', '/manager/clients', '/manager/tokens', '/manager/bulk-unlock']) {
      const getSub = await request(app()).get(subPath).set('Cookie', cookie);
      expect(getSub.status).toBe(200);

      const postNoCsrf = await request(app()).post(subPath).set('Cookie', cookie).type('form').send({});
      expect(postNoCsrf.status).toBe(403);
    }

    const logoutNoCsrf = await request(app()).post('/manager/logout').set('Cookie', cookie).type('form').send({});
    expect(logoutNoCsrf.status).toBe(403);

    const logoutOk = await request(app()).post('/manager/logout').set('Cookie', cookie).type('form').send({ csrf });
    expect(logoutOk.status).toBe(303);
    expect(logoutOk.headers.location).toBe('/manager/login');
    const cleared = extractCookie(logoutOk.headers['set-cookie'], SESSION_COOKIE);
    expect(cleared).toMatch(/Expires=Thu, 01 Jan 1970/i);
  });

  it('sanitizes external next redirects after login', async () => {
    const login = await signIn({ password: PASSWORD, code: totpCode(SECRET), next: 'https://evil.example/steal' });
    expect(login.status).toBe(303);
    expect(login.headers.location).toBe('/manager');
  });

  it('returns 401 on unauthenticated POST to protected manager routes', async () => {
    const res = await request(app()).post('/manager/logout').type('form').send({});
    expect(res.status).toBe(401);
  });

  it('rate limits repeated login failures from the same IP', async () => {
    let lastStatus = 0;
    for (let i = 0; i < 12; i++) {
      const res = await signIn({ password: 'wrong-password', code: '123456' });
      lastStatus = res.status;
      if (lastStatus === 429) break;
    }
    expect(lastStatus).toBe(429);
  });
});

describe('/manager HTTPS cookie prefix', () => {
  let dir: string;
  let hub: Hub;

  beforeAll(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-hub-manager-https-'));
    const configPath = path.join(dir, 'mcp.json');
    fs.writeFileSync(configPath, JSON.stringify({ mcpServers: {} }));
    hub = await createHub({
      externalUrl: HTTPS_ORIGIN,
      configPath,
      dataPath: path.join(dir, 'data'),
      password: PASSWORD,
      idleTimeoutMinutes: 0
    });
  }, 30_000);

  afterAll(async () => {
    hub?.stopMaintenance();
    hub?.watcher.stop();
    await hub?.supervisor.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('issues __Host-mcp_hub_session with Secure, HttpOnly and SameSite=Lax on HTTPS', async () => {
    const app = hub.app as Parameters<typeof request>[0];
    const login = await request(app).post('/manager/login').type('form').send({ password: PASSWORD });
    expect(login.status).toBe(303);

    const expectedName = sessionCookieName(true);
    expect(expectedName).toBe('__Host-mcp_hub_session');
    const setCookie = extractCookie(login.headers['set-cookie'], expectedName);
    expect(setCookie).toBeDefined();
    expect(setCookie).toMatch(/Secure/i);
    expect(setCookie).toMatch(/HttpOnly/i);
    expect(setCookie).toMatch(/SameSite=Lax/i);
    expect(setCookie).toMatch(/Path=\//i);
    expect(setCookie).toMatch(/Max-Age=1800/i);
    expect(readSessionCookie(cookiePair(setCookie!), hub.store.cookieSecret, true, '')).toBeDefined();
  });
});
