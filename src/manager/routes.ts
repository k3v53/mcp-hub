import express, { Router } from 'express';
import type { NextFunction, Request, Response } from 'express';

import type { OperatorFactors } from '../auth/factors.js';
import { authSecurityHeaders } from '../auth/headers.js';
import { escapeHtml } from '../auth/page.js';
import { earlyRateLimit } from '../auth/rate-limit.js';
import { createSessionCookie, csrfToken, readSessionCookie, SESSION_TTL_MS, sessionCookieName, verifyCsrfToken } from '../auth/session.js';
import type { AuthStore } from '../auth/store.js';
import { logSafe } from '../auth/text.js';
import type { ConfigWatcher } from '../config.js';
import type { Supervisor, UpstreamAuthRegistry } from '../supervisor.js';
import type { UnlockGate } from '../unlock/gate.js';
import { renderBadge, renderManagerLoginPage, renderManagerMessagePage, renderManagerPage } from './layout.js';
import type { ManagerTab } from './layout.js';
import { createManagerServerLifecycleRoutes, createManagerUpstreamsRoutes } from './upstreams.js';

export interface ManagerRoutesOptions {
  store: AuthStore;
  factors: OperatorFactors;
  supervisor: Supervisor;
  watcher: ConfigWatcher;
  externalUrl: string;
  /** Optional hooks passed through for T2/T3/T4 sub-routers. */
  upstreamAuth?: UpstreamAuthRegistry;
  unlockGate?: UnlockGate;
  poke?: () => void;
  /** Must match `src/upstream/routes.ts` and `src/auth/oidc/interactions.ts`. */
  sessionScope?: string;
  /** Mount points for Ola 2 sub-routers (T2, T3, T4). */
  upstreamsRouter?: Router;
  clientsRouter?: Router;
  tokensRouter?: Router;
  bulkUnlockRouter?: Router;
}

/** Restricts `?next=` redirects to internal `/manager` paths. */
export function safeManagerNext(raw: unknown): string {
  if (typeof raw !== 'string') return '/manager';
  if (!raw.startsWith('/manager')) return '/manager';
  if (raw.startsWith('//') || raw.includes('\\') || /[\r\n]/.test(raw)) return '/manager';
  const afterPrefix = raw.charAt('/manager'.length);
  if (afterPrefix !== '' && afterPrefix !== '/' && afterPrefix !== '?' && afterPrefix !== '#') return '/manager';
  return raw;
}

function buildPlaceholderRouter(tab: ManagerTab, title: string, description: string, wave: string): Router {
  const sub = Router();
  sub.get('/', (_req, res) => {
    const csrf = String(res.locals.managerCsrf ?? '');
    res.type('html').send(
      renderManagerPage({
        title,
        activeTab: tab,
        csrf,
        content: `<div class="card">
  <div class="row-actions">${renderBadge(`Pendiente · ${wave}`, 'muted')}</div>
  <h2 class="mt-1">${escapeHtml(title)}</h2>
  <p>${escapeHtml(description)}</p>
  <a class="btn btn-secondary" href="/manager">Volver al resumen</a>
</div>`
      })
    );
  });
  sub.post('/', (_req, res) => {
    res.status(501).type('html').send(renderManagerMessagePage('No implementado', `${title} se implementará en ${wave}.`));
  });
  return sub;
}

export function createManagerRoutes(options: ManagerRoutesOptions): Router {
  const { store, factors, supervisor, watcher, externalUrl } = options;
  const router = Router();
  const secure = new URL(externalUrl).protocol === 'https:';
  const sessionScope = options.sessionScope ?? (factors.requiresCode ? 'totp' : '');
  const cookieName = sessionCookieName(secure);
  const cookieOptions = { httpOnly: true, secure, sameSite: 'lax' as const, path: '/' };
  const form = express.urlencoded({ extended: false, limit: '16kb' });

  router.use(authSecurityHeaders);
  router.use(earlyRateLimit(15 * 60_000, 100, 500));

  const readSession = (req: Request): string | undefined => readSessionCookie(req.headers.cookie, store.cookieSecret, secure, sessionScope);

  const requireManagerSession = (req: Request, res: Response, next: NextFunction): void => {
    const session = readSession(req);
    if (!session) {
      if (req.method === 'GET' || req.method === 'HEAD') {
        const nextPath = safeManagerNext(req.originalUrl);
        res.redirect(303, `/manager/login?next=${encodeURIComponent(nextPath)}`);
        return;
      }
      res.status(401).type('html').send(renderManagerMessagePage('Sesión requerida', 'Tu sesión expiró o no iniciaste sesión.', '/manager/login', 'Iniciar sesión'));
      return;
    }
    res.locals.managerSession = session;
    res.locals.managerCsrf = csrfToken(session, store.cookieSecret);
    next();
  };

  const requireCsrf = (req: Request, res: Response, next: NextFunction): void => {
    if (req.method !== 'POST') {
      next();
      return;
    }
    const session = typeof res.locals.managerSession === 'string' ? res.locals.managerSession : undefined;
    const token = (req.body as Record<string, unknown> | undefined)?.csrf;
    if (!session || !verifyCsrfToken(session, token, store.cookieSecret)) {
      res.status(403).type('html').send(renderManagerMessagePage('CSRF inválido', 'El token de seguridad del formulario falta o expiró. Recargá la página e intentá de nuevo.'));
      return;
    }
    next();
  };

  router.get('/login', (req, res) => {
    const nextPath = safeManagerNext(req.query.next);
    if (readSession(req)) {
      res.redirect(303, nextPath);
      return;
    }
    const disabled = !factors.enabled;
    res
      .status(disabled ? 503 : 200)
      .type('html')
      .send(
        renderManagerLoginPage({
          next: nextPath,
          askForCode: factors.requiresCode,
          disabled,
          ...(disabled ? { error: 'El inicio de sesión está deshabilitado: revisá la configuración de contraseña y TOTP del hub.' } : {})
        })
      );
  });

  router.post('/login', form, (req, res) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const nextPath = safeManagerNext(body.next);
    const ip = req.ip ?? 'unknown';
    const verdict = factors.verify(ip, { password: body.password, code: body.code });

    if (verdict.outcome !== 'ok') {
      if (verdict.outcome === 'paused') res.set('Retry-After', String(verdict.retryAfterSeconds));
      const [status, error] =
        verdict.outcome === 'disabled'
          ? [503, 'El inicio de sesión está deshabilitado: revisá la configuración de contraseña y TOTP del hub.']
          : verdict.outcome === 'rate_limited'
            ? [429, 'Demasiados intentos. Volvé a intentar más tarde.']
            : verdict.outcome === 'paused'
              ? [429, `Demasiados intentos. Esperá ${verdict.retryAfterSeconds} segundos.`]
              : verdict.outcome === 'replayed_code'
                ? [401, 'Este código TOTP ya fue usado. Esperá el siguiente.']
                : [401, factors.requiresCode ? 'Contraseña o código incorrecto.' : 'Contraseña incorrecta.'];
      res
        .status(status)
        .type('html')
        .send(renderManagerLoginPage({ next: nextPath, askForCode: factors.requiresCode, disabled: verdict.outcome === 'disabled', error }));
      return;
    }

    console.log(`mcp-hub: manager login succeeded from ${logSafe(ip)}`);
    res.cookie(cookieName, createSessionCookie(store.cookieSecret, sessionScope), {
      ...cookieOptions,
      maxAge: SESSION_TTL_MS
    });
    res.redirect(303, nextPath);
  });

  // Everything below requires a valid operator session; every POST also requires CSRF.
  router.use(requireManagerSession);
  router.use(form);
  router.use(requireCsrf);

  router.post('/logout', (_req, res) => {
    res.clearCookie(cookieName, cookieOptions);
    res.redirect(303, '/manager/login');
  });

  router.get('/', (_req, res) => {
    const csrf = String(res.locals.managerCsrf ?? '');
    const managedServers = [...supervisor.servers.values()];
    const totalServers = managedServers.length;
    const upServers = managedServers.filter(s => s.state === 'up').length;
    const sleepingServers = managedServers.filter(s => s.state === 'sleeping').length;
    const unauthorizedServers = managedServers.filter(s => s.state === 'unauthorized').length;
    const issueServers = managedServers.filter(s => s.state === 'down' || s.state === 'stopped').length;

    const upstreamCreds = store.listUpstreamCredentials();
    const pendingUpstreams = [...watcher.current].filter(([name, cfg]) => {
      if (cfg.kind !== 'remote' || !cfg.oauth) return false;
      const managed = supervisor.get(name);
      if (managed?.state === 'unauthorized') return true;
      return !upstreamCreds[name]?.tokens;
    }).length;
    const inFlightLogins = Object.keys(store.listUpstreamLogins()).length;

    const activeClients = Object.keys(store.listApprovals()).length;
    const nowSec = Math.floor(Date.now() / 1000);
    const activeTokens = Object.values(store.listApiTokens()).filter(t => t.expiresAt > nowSec).length;
    const activeUnlocks = store.unlockGrants().length;

    const content = `
<div class="grid">
  <section class="card">
    <div class="stat-sub">Servidores</div>
    <div class="stat">${totalServers}</div>
    <div class="row-actions">
      ${renderBadge(`${upServers} up`, upServers > 0 ? 'ok' : 'muted')}
      ${renderBadge(`${sleepingServers} sleeping`, 'muted')}
      ${issueServers > 0 ? renderBadge(`${issueServers} down/stopped`, 'danger') : ''}
    </div>
  </section>
  <section class="card">
    <div class="stat-sub">Upstreams pendientes</div>
    <div class="stat">${pendingUpstreams}</div>
    <div class="row-actions">
      ${unauthorizedServers > 0 ? renderBadge(`${unauthorizedServers} unauthorized`, 'warn') : renderBadge('Al día', 'ok')}
      ${inFlightLogins > 0 ? renderBadge(`${inFlightLogins} login en curso`, 'accent') : ''}
    </div>
  </section>
  <section class="card">
    <div class="stat-sub">Clientes aprobados</div>
    <div class="stat">${activeClients}</div>
    <div class="stat-sub">${activeTokens} API token${activeTokens === 1 ? '' : 's'} vigente${activeTokens === 1 ? '' : 's'}</div>
  </section>
  <section class="card">
    <div class="stat-sub">Unlocks vigentes</div>
    <div class="stat">${activeUnlocks}</div>
    <div class="row-actions">
      ${activeUnlocks > 0 ? renderBadge('Activos', 'warn') : renderBadge('Todo bloqueado', 'ok')}
    </div>
  </section>
</div>
<section class="card">
  <h2>Accesos rápidos</h2>
  <p>Sesión unificada activa (TTL 30 min, compartida con el callback OAuth upstream).</p>
  <div class="row-actions">
    <a class="btn" href="/manager/upstreams">Servidores &amp; Upstreams</a>
    <a class="btn btn-secondary" href="/manager/clients">Clientes OAuth</a>
    <a class="btn btn-secondary" href="/manager/tokens">API Tokens</a>
    <a class="btn btn-secondary" href="/manager/bulk-unlock">Unlocks en masa</a>
    <a class="btn btn-secondary" href="/unlock">Abrir /unlock ↗</a>
  </div>
</section>`;

    res.type('html').send(
      renderManagerPage({
        title: 'Resumen',
        activeTab: 'overview',
        csrf,
        content
      })
    );
  });

  // Mount points ready for T2, T3 and T4 sub-routers.
  const upstreamsDeps = { store, supervisor, watcher, externalUrl, upstreamAuth: options.upstreamAuth };
  router.use('/upstreams', options.upstreamsRouter ?? createManagerUpstreamsRoutes(upstreamsDeps));
  router.use('/servers', createManagerServerLifecycleRoutes(upstreamsDeps));
  router.use(
    '/clients',
    options.clientsRouter ??
      buildPlaceholderRouter('clients', 'Clientes OAuth', 'Gestión de clientes aprobados, alias persistentes, actividad y revocación.', 'T3 (Ola 2)')
  );
  router.use(
    '/tokens',
    options.tokensRouter ??
      buildPlaceholderRouter('tokens', 'API Tokens', 'Emisión, listado y revocación de API tokens.', 'T3 (Ola 2)')
  );
  router.use(
    '/bulk-unlock',
    options.bulkUnlockRouter ??
      buildPlaceholderRouter('bulk-unlock', 'Unlocks en masa', 'Matriz servidores × clientes con tope máximo y deduplicación.', 'T4 (Ola 2)')
  );

  return router;
}
