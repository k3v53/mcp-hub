import express, { Router } from 'express';
import type { Request, Response } from 'express';

import type { OperatorFactors } from '../auth/factors.js';
import { authSecurityHeaders } from '../auth/headers.js';
import { earlyRateLimit } from '../auth/rate-limit.js';
import { createSessionCookie, csrfToken, readSessionCookie, SESSION_TTL_MS, sessionCookieName, verifyCsrfToken } from '../auth/session.js';
import { sign, signatureMatches } from '../auth/signed-token.js';
import type { AuthStore } from '../auth/store.js';
import { logSafe } from '../auth/text.js';
import type { UnlockGate } from './gate.js';
import { renderDashboard, renderGrantList, renderOutcome, renderRequestPage, renderSignIn, durationLabel, untilLabel } from './pages.js';
import { defaultDuration, describeLock, durationChoices } from './policy.js';
import type { UnlockDuration, UnlockPolicy } from './policy.js';
import type { UnlockRequest } from './runtime.js';
import { REQUEST_TTL_MS } from './runtime.js';

export interface UnlockRoutesOptions {
  gate: UnlockGate;
  store: AuthStore;
  factors: OperatorFactors;
  secret: string;
  /** The current policy of a server, if it is still locked. */
  policyFor: (server: string) => UnlockPolicy | undefined;
  /** Every server that has `unlock`, for the dashboard. */
  lockedServers: () => string[];
  /** Told after a grant was made or ended. */
  poke?: () => void;
  /** External hub URL, used to decide whether the session cookie uses `__Host-`. */
  externalUrl?: string;
  /** Must match `src/manager/routes.ts`, `src/upstream/routes.ts`, and `src/auth/oidc/interactions.ts`. */
  sessionScope?: string;
}

const asyncHandler =
  (handler: (req: Request, res: Response) => Promise<void> | void): express.RequestHandler =>
  (req, res, next) => {
    Promise.resolve(handler(req, res)).catch(next);
  };

const choicesFor = (request: UnlockRequest, policy: UnlockPolicy) => {
  const choices = durationChoices(policy, request.tool !== undefined && request.argsComplete !== false);
  return { choices, selected: defaultDuration(choices) };
};

const parseDuration = (raw: unknown, choices: readonly UnlockDuration[]): UnlockDuration | undefined => {
  const value: UnlockDuration | undefined = raw === 'once' ? 'once' : typeof raw === 'string' && /^\d{1,5}$/.test(raw) ? Number(raw) : undefined;
  return value !== undefined && choices.includes(value) ? value : undefined;
};

const describeGrant = (duration: UnlockDuration, now: number, rolling = false) =>
  duration === 'once'
    ? 'for this one call'
    : rolling
      ? `for ${durationLabel(duration)} of inactivity (rolling), until ${untilLabel(now + duration * 60_000)}`
      : `for ${durationLabel(duration)}, until ${untilLabel(now + duration * 60_000)}`;

const notFound = (res: Response) =>
  res.status(404).type('html').send(renderOutcome('Link expired', 'This unlock link has expired or does not exist. Ask the model to call the tool again for a new one.'));

/** The unlock pages; no state changes on GET. */
export function createUnlockRoutes(options: UnlockRoutesOptions): Router {
  const { gate, store, factors, secret } = options;
  const runtime = gate.runtime;
  const router = Router();
  router.use(authSecurityHeaders);
  router.use(earlyRateLimit(15 * 60_000, 100, 500));
  const form = express.urlencoded({ extended: false, limit: '4kb' });
  const askForCode = { askForCode: factors.requiresCode };
  const sessionScope = options.sessionScope ?? (factors.requiresCode ? 'totp' : '');
  const configuredSecure = options.externalUrl ? new URL(options.externalUrl).protocol === 'https:' : undefined;
  const isSecure = (req: Request): boolean => {
    if (configuredSecure !== undefined) return configuredSecure;
    const forwarded = String(req.headers['x-forwarded-proto'] ?? '').split(',')[0].trim();
    return req.secure || forwarded === 'https';
  };
  const readSession = (req: Request): string | undefined => readSessionCookie(req.headers.cookie, secret, isSecure(req), sessionScope);
  const issueSession = (req: Request, res: Response): string => {
    const secure = isSecure(req);
    const session = createSessionCookie(secret, sessionScope);
    res.cookie(sessionCookieName(secure), session, {
      httpOnly: true,
      secure,
      sameSite: 'lax',
      path: '/',
      maxAge: SESSION_TTL_MS
    });
    return session;
  };
  const csrfFor = (id: string) => sign(`unlock-request:${id}`, secret);
  const names = (clientId: string) => store.resolveClientDisplayName(clientId);
  const originalNames = (clientId: string) => store.getClient(clientId)?.client_name ?? store.getApproval(clientId)?.clientName;

  const grantFor = (request: UnlockRequest, duration: UnlockDuration, policy: UnlockPolicy, now: number): string => {
    const base = { server: request.server, clientId: request.clientId, grantedAt: now, by: 'page' as const, ...(request.grantId !== undefined ? { grantId: request.grantId } : {}) };
    if (duration === 'once') {
      return store.addUnlockGrant({ ...base, kind: 'once', tool: request.tool, argsHash: request.argsHash, expiresAt: now + REQUEST_TTL_MS });
    }
    const ttlMs = duration * 60_000;
    return store.addUnlockGrant({ ...base, kind: 'window', expiresAt: now + ttlMs, ...(policy.rolling ? { ttlMs } : {}) });
  };

  /** Sends the right answer for a verdict that was not ok; true when it answered. */
  const refused = (res: Response, verdict: ReturnType<OperatorFactors['verify']>, render: (error: string) => string): boolean => {
    if (verdict.outcome === 'ok') return false;
    if (verdict.outcome === 'paused') res.set('Retry-After', String(verdict.retryAfterSeconds));
    const [status, message] =
      verdict.outcome === 'disabled'
        ? [503, 'Unlocking is disabled: this hub has no usable operator sign-in.']
        : verdict.outcome === 'rate_limited'
          ? [429, 'Too many attempts. Try again later.']
          : verdict.outcome === 'paused'
            ? [429, `Too many attempts. Try again in ${verdict.retryAfterSeconds} seconds.`]
            : verdict.outcome === 'replayed_code'
              ? [401, 'This code was already used. Wait for the next one.']
              : [401, factors.requiresCode ? 'Wrong password or code' : 'Wrong password'];
    res.status(status).type('html').send(render(message));
    return true;
  };

  router.get(
    '/r/:id',
    asyncHandler((req, res) => {
      const request = runtime.get(String(req.params.id));
      if (!request) return void notFound(res);
      if (request.status !== 'pending') {
        return void res.type('html').send(renderOutcome(request.status === 'approved' ? 'Already unlocked' : 'Denied', `This request for "${request.server}" was already decided.`));
      }
      const policy = options.policyFor(request.server);
      if (!policy) return void res.status(410).type('html').send(renderOutcome('Not locked any more', `Server "${request.server}" is no longer locked.`));
      res
        .status(factors.enabled ? 200 : 503)
        .type('html')
        .send(
          renderRequestPage({
            request,
            lockDescription: describeLock(policy),
            ...choicesFor(request, policy),
            csrf: csrfFor(request.id),
            factors: askForCode,
            ...(factors.enabled ? {} : { error: 'Unlocking is disabled: this hub has no usable operator sign-in.' })
          })
        );
    })
  );

  router.post(
    '/r/:id',
    form,
    asyncHandler((req, res) => {
      const id = String(req.params.id);
      const request = runtime.get(id);
      if (!request) return void notFound(res);
      const body = req.body as Record<string, unknown>;
      if (typeof body.csrf !== 'string' || !signatureMatches(`unlock-request:${id}`, body.csrf, secret)) {
        return void res.status(403).type('html').send(renderOutcome('Form expired', 'This form is no longer valid. Open the link again.'));
      }
      if (request.status !== 'pending') return void res.type('html').send(renderOutcome('Already decided', `This request for "${request.server}" was already decided.`));
      if (body.action === 'deny') {
        runtime.decide(id, 'denied');
        console.log(`mcp-hub: [${request.server}] unlock request denied, code ${request.code}`);
        return void res.type('html').send(renderOutcome('Denied', `"${request.server}" stays locked. The model is told when it asks again.`));
      }
      const policy = options.policyFor(request.server);
      if (!policy) return void res.status(410).type('html').send(renderOutcome('Not locked any more', `Server "${request.server}" is no longer locked.`));
      const { choices, selected } = choicesFor(request, policy);
      const page = (error: string) =>
        renderRequestPage({ request, lockDescription: describeLock(policy), choices, selected, csrf: csrfFor(id), factors: askForCode, error });
      const duration = parseDuration(body.duration, choices);
      if (duration === undefined) return void res.status(400).type('html').send(page('Choose how long to unlock for.'));
      const verdict = factors.verify(req.ip ?? 'unknown', { password: body.password, code: body.code });
      if (refused(res, verdict, page)) return;
      if (!runtime.decide(id, 'approved')) return void res.type('html').send(renderOutcome('Already decided', 'This request was decided meanwhile.'));
      const now = Date.now();
      grantFor(request, duration, policy, now);
      options.poke?.();
      console.log(`mcp-hub: [${request.server}] unlocked ${duration === 'once' ? 'for one call' : `for ${duration} minutes${policy.rolling ? ' (rolling)' : ''}`}, code ${request.code}`);
      const session = issueSession(req, res);
      const csrf = csrfToken(session, secret);
      res
        .type('html')
        .send(
          renderOutcome(
            'Unlocked',
            `"${request.server}" is unlocked ${describeGrant(duration, now, policy.rolling)}. Go back to your chat and ask the model to try again.`,
            renderGrantList(store.unlockGrants(), csrf, names, { originalNames, now })
          )
        );
    })
  );

  const dashboard = (res: Response, csrf: string, notice?: string) => {
    const now = Date.now();
    const pending = runtime.pending().flatMap(request => {
      const policy = options.policyFor(request.server);
      return policy ? [{ request, ...choicesFor(request, policy) }] : [];
    });
    const lockable = options.lockedServers().flatMap(server => {
      const policy = options.policyFor(server);
      return policy ? [{ server, choices: durationChoices(policy, false) }] : [];
    });
    const clients = Object.entries(store.listApprovals()).map(([clientId]) => ({
      clientId,
      name: store.resolveClientDisplayName(clientId)
    }));
    res.type('html').send(renderDashboard({ csrf, pending, grants: store.unlockGrants(), names, originalNames, lockable, clients, now, ...(notice ? { notice } : {}) }));
  };

  router.get('/', (req, res) => {
    const session = readSession(req);
    if (session) {
      dashboard(res, csrfToken(session, secret));
      return;
    }
    res.status(factors.enabled ? 200 : 503).type('html').send(renderSignIn(askForCode, factors.enabled ? undefined : 'Unlocking is disabled: this hub has no usable operator sign-in.'));
  });

  router.post(
    '/',
    form,
    asyncHandler((req, res) => {
      const body = req.body as Record<string, unknown>;
      const verdict = factors.verify(req.ip ?? 'unknown', { password: body.password, code: body.code });
      if (refused(res, verdict, error => renderSignIn(askForCode, error))) return;
      const session = issueSession(req, res);
      dashboard(res, csrfToken(session, secret));
    })
  );

  /** Every dashboard action needs a valid unified session cookie and session-bound CSRF token. */
  const withSession =
    (handler: (req: Request, res: Response, csrf: string) => void): express.RequestHandler =>
    (req, res) => {
      const session = readSession(req);
      if (!session) {
        res.status(401).type('html').send(renderSignIn(askForCode, 'Signed out. Sign in again.'));
        return;
      }
      const token = (req.body as Record<string, unknown> | undefined)?.csrf;
      if (!verifyCsrfToken(session, token, secret)) {
        res.status(403).type('html').send(renderOutcome('Form expired', 'This form is no longer valid. Reload /unlock and try again.'));
        return;
      }
      handler(req, res, csrfToken(session, secret));
    };

  router.post(
    '/decide',
    form,
    withSession((req, res, csrf) => {
      const body = req.body as Record<string, unknown>;
      const request = runtime.get(String(body.request ?? ''));
      const policy = request && options.policyFor(request.server);
      if (!request || !policy || request.status !== 'pending') return dashboard(res, csrf, 'That request is gone or was already decided.');
      if (body.action === 'deny') {
        runtime.decide(request.id, 'denied');
        console.log(`mcp-hub: [${request.server}] unlock request denied, code ${request.code}`);
        return dashboard(res, csrf, `Denied the request for "${request.server}".`);
      }
      const duration = parseDuration(body.duration, choicesFor(request, policy).choices);
      if (duration === undefined || !runtime.decide(request.id, 'approved')) return dashboard(res, csrf, 'Choose how long to unlock for.');
      const now = Date.now();
      grantFor(request, duration, policy, now);
      options.poke?.();
      console.log(`mcp-hub: [${request.server}] unlocked ${duration === 'once' ? 'for one call' : `for ${duration} minutes${policy.rolling ? ' (rolling)' : ''}`}, code ${request.code}`);
      dashboard(res, csrf, `"${request.server}" is unlocked ${describeGrant(duration, now, policy.rolling)}.`);
    })
  );

  router.post(
    '/grant',
    form,
    withSession((req, res, csrf) => {
      const body = req.body as Record<string, unknown>;
      const server = String(body.server ?? '');
      const clientId = String(body.client ?? '');
      const policy = options.policyFor(server);
      if (!policy || !store.getApproval(clientId)) return dashboard(res, csrf, 'Choose a locked server and an approved client.');
      const duration = parseDuration(body.duration, durationChoices(policy, false));
      if (duration === undefined || duration === 'once') return dashboard(res, csrf, `Choose a duration ${server} allows.`);
      const now = Date.now();
      const ttlMs = duration * 60_000;
      store.addUnlockGrant({ server, clientId, kind: 'window', grantedAt: now, expiresAt: now + ttlMs, ...(policy.rolling ? { ttlMs } : {}), by: 'page' });
      options.poke?.();
      console.log(`mcp-hub: [${server}] unlocked ahead of a call for ${duration} minutes${policy.rolling ? ' (rolling)' : ''}, for client ${logSafe(JSON.stringify(clientId))} and all its authorizations`);
      dashboard(res, csrf, `"${server}" is unlocked for every authorization of that client ${describeGrant(duration, now, policy.rolling)}.`);
    })
  );

  router.post(
    '/lock',
    form,
    withSession((req, res, csrf) => {
      const id = String((req.body as Record<string, unknown>).grant ?? '');
      const ended = id ? store.revokeUnlockGrants({ id }) : 0;
      if (ended > 0) {
        options.poke?.();
        console.log('mcp-hub: an unlock was ended early from the unlock page');
      }
      dashboard(res, csrf, ended > 0 ? 'Locked again.' : 'That unlock had already ended.');
    })
  );

  router.post(
    '/lock-client',
    form,
    withSession((req, res, csrf) => {
      const clientId = String((req.body as Record<string, unknown>).client ?? '').trim();
      if (!clientId) return dashboard(res, csrf, 'Choose a client to lock.');
      const ended = store.revokeUnlockGrants({ clientId });
      if (ended > 0) {
        options.poke?.();
        console.log(`mcp-hub: ${ended} unlock(s) ended early for client ${logSafe(JSON.stringify(clientId))} from the unlock page`);
      }
      const label = store.resolveClientDisplayName(clientId);
      dashboard(res, csrf, ended > 0 ? `Locked ${ended} ${ended === 1 ? 'unlock' : 'unlocks'} for "${label}".` : `No active unlocks for "${label}".`);
    })
  );

  return router;
}
