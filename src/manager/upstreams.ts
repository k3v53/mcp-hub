import { Router } from 'express';

import { escapeHtml } from '../auth/page.js';
import type { AuthStore } from '../auth/store.js';
import { logSafe } from '../auth/text.js';
import type { ConfigWatcher } from '../config.js';
import type { ServerState, Supervisor, UpstreamAuthRegistry } from '../supervisor.js';
import { authFor, requireOAuthServer, startUpstreamLogin, UpstreamCommandError, upstreamStatus } from '../upstream/login.js';
import type { UpstreamStatus } from '../upstream/login.js';
import { renderBadge, renderManagerMessagePage, renderManagerPage } from './layout.js';
import type { ManagerBadgeTone, ManagerBanner } from './layout.js';

export interface ManagerUpstreamsOptions {
  store: AuthStore;
  supervisor: Supervisor;
  watcher: ConfigWatcher;
  externalUrl: string;
  upstreamAuth?: UpstreamAuthRegistry;
}

const UPSTREAM_STATE_LABELS: Record<UpstreamStatus['state'], { label: string; tone: ManagerBadgeTone }> = {
  authorized: { label: 'Autorizado', tone: 'ok' },
  expired: { label: 'Vencido', tone: 'warn' },
  login_required: { label: 'Requiere login', tone: 'danger' },
  stale: { label: 'Configuración cambiada', tone: 'warn' }
};

const SERVER_STATE_TONES: Record<ServerState, ManagerBadgeTone> = {
  up: 'ok',
  sleeping: 'muted',
  starting: 'accent',
  unauthorized: 'warn',
  down: 'danger',
  stopped: 'danger'
};

const ERROR_MESSAGES: Record<string, string> = {
  login_expired: 'La autorización expiró o ya fue utilizada. Iniciá el login nuevamente.',
  no_code: 'El proveedor OAuth no devolvió un código de autorización.',
  unknown_server: 'El servidor indicado no existe o no tiene configuración OAuth.',
  exchange_failed: 'El proveedor OAuth rechazó el intercambio del código. Revisá el log del hub.',
  refresh_failed: 'No se pudo refrescar el token del upstream. Revisá el log del hub o volvé a iniciar sesión.',
  logout_failed: 'No se pudo desconectar el upstream. Revisá el log del hub.',
  wake_failed: 'No se pudo despertar el servidor. Revisá el log del hub.',
  sleep_failed: 'No se pudo dormir el servidor. Revisá el log del hub.',
  not_on_demand: 'Este servidor no está configurado como on-demand.'
};

function buildBanner(query: Record<string, unknown>): ManagerBanner | undefined {
  const ok = typeof query.ok === 'string' && query.ok.length > 0 ? logSafe(query.ok, 80) : undefined;
  const action = typeof query.action === 'string' ? query.action : undefined;
  const warn = typeof query.warn === 'string' ? query.warn : undefined;
  if (ok) {
    if (action === 'refresh') return { tone: 'ok', message: `Token de ${ok} refrescado correctamente.` };
    if (action === 'logout') {
      return warn === 'revoke_partial'
        ? { tone: 'warn', message: `Se borraron las credenciales locales de ${ok}, pero la revocación remota fue parcial. Revisá el log del hub.` }
        : { tone: 'ok', message: `${ok} desconectado correctamente.` };
    }
    if (action === 'wake') return { tone: 'ok', message: `Servidor ${ok} encendido.` };
    if (action === 'sleep') return { tone: 'ok', message: `Servidor ${ok} puesto en reposo.` };
    return { tone: 'ok', message: `${ok} autorizado correctamente.` };
  }
  const err = typeof query.err === 'string' && query.err.length > 0 ? logSafe(query.err, 80) : undefined;
  if (!err) return undefined;
  const server = typeof query.server === 'string' && query.server.length > 0 ? ` (${logSafe(query.server, 80)})` : '';
  const known = ERROR_MESSAGES[err];
  if (known) return { tone: 'error', message: `${known}${server}` };
  return { tone: 'error', message: `El proveedor OAuth rechazó la autorización (${err}). No se realizaron cambios.${server}` };
}

function formatExpiry(iso?: string): string {
  if (!iso) return '—';
  return escapeHtml(iso.replace('T', ' ').slice(0, 19) + ' UTC');
}

function resolveUpstreamAuth(options: ManagerUpstreamsOptions, name: string) {
  const server = requireOAuthServer(options.watcher.current, name);
  return options.upstreamAuth?.get(name) ?? authFor(options.store, options.externalUrl, name, server);
}

function renderUpstreamsSection(rows: UpstreamStatus[], csrf: string): string {
  if (rows.length === 0) {
    return `<section class="card">
  <h2>Upstreams OAuth</h2>
  <p>No hay servidores remotos con bloque <code>oauth</code> configurado en <code>mcp.json</code>.</p>
</section>`;
  }

  const body = rows
    .map(row => {
      const meta = UPSTREAM_STATE_LABELS[row.state];
      const serverParam = encodeURIComponent(row.server);
      const pendingBadge = row.loginPending ? ` ${renderBadge('Login pendiente', 'accent')}` : '';
      const loginLabel = row.state === 'authorized' || row.state === 'expired' ? 'Reautenticar' : 'Conectar';
      const loginButton =
        row.grant === 'authorization_code'
          ? `<form method="post" action="/manager/upstreams/${serverParam}/login">
              <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
              <button class="btn" type="submit">${loginLabel}</button>
            </form>`
          : '';
      return `<tr>
        <td><strong>${escapeHtml(row.server)}</strong></td>
        <td>${renderBadge(meta.label, meta.tone)}${pendingBadge}</td>
        <td>${escapeHtml(row.mode)} / ${escapeHtml(row.grant)}</td>
        <td>${row.hasRefreshToken ? renderBadge('Sí', 'ok') : renderBadge('No', 'muted')}</td>
        <td class="muted">${formatExpiry(row.accessTokenValidUntil)}</td>
        <td>
          <div class="row-actions">
            ${loginButton}
            <form method="post" action="/manager/upstreams/${serverParam}/refresh">
              <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
              <button class="btn btn-secondary" type="submit">Refrescar token</button>
            </form>
            <form method="post" action="/manager/upstreams/${serverParam}/logout">
              <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
              <button class="btn btn-danger" type="submit">Desconectar</button>
            </form>
          </div>
        </td>
      </tr>`;
    })
    .join('\n');

  return `<section class="card">
  <h2>Upstreams OAuth</h2>
  <p>Conectá, reautenticá, refrescá o desconectá servidores remotos usando tu sesión actual de /manager.</p>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Servidor</th>
          <th>Estado OAuth</th>
          <th>Modo / Grant</th>
          <th>Refresh</th>
          <th>Vencimiento access token</th>
          <th>Acciones</th>
        </tr>
      </thead>
      <tbody>
        ${body}
      </tbody>
    </table>
  </div>
</section>`;
}

function renderServersSection(options: ManagerUpstreamsOptions, csrf: string): string {
  const entries = [...options.supervisor.servers.entries()].toSorted(([a], [b]) => a.localeCompare(b));
  if (entries.length === 0) {
    return `<section class="card mt-1">
  <h2>Estado de servidores</h2>
  <p>No hay servidores registrados en el supervisor.</p>
</section>`;
  }

  const body = entries
    .map(([name, managed]) => {
      const kind = options.watcher.current.get(name)?.kind ?? '—';
      const tone = SERVER_STATE_TONES[managed.state];
      const serverParam = encodeURIComponent(name);
      const safeError = managed.lastError ? escapeHtml(logSafe(managed.lastError, 160)) : '<span class="muted">—</span>';
      let actions: string;
      if (!managed.onDemand) {
        actions = renderBadge('Siempre activo', 'muted');
      } else {
        const wakeBtn =
          managed.state === 'sleeping' || managed.state === 'down'
            ? `<form method="post" action="/manager/servers/${serverParam}/wake">
                <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
                <button class="btn" type="submit">Wake</button>
              </form>`
            : '';
        const sleepBtn =
          managed.state !== 'sleeping' && managed.state !== 'stopped'
            ? `<form method="post" action="/manager/servers/${serverParam}/sleep">
                <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
                <button class="btn btn-secondary" type="submit">Sleep</button>
              </form>`
            : '';
        actions = `<div class="row-actions">${wakeBtn}${sleepBtn}</div>`;
      }
      return `<tr>
        <td><strong>${escapeHtml(name)}</strong></td>
        <td class="muted">${escapeHtml(kind)}</td>
        <td>${renderBadge(managed.state, tone)}</td>
        <td>${managed.onDemand ? renderBadge('On-demand', 'accent') : renderBadge('No', 'muted')}</td>
        <td>${safeError}</td>
        <td>${actions}</td>
      </tr>`;
    })
    .join('\n');

  return `<section class="card mt-1">
  <h2>Estado de servidores</h2>
  <p>Ciclo de vida en vivo de todos los servidores del hub y control manual Wake/Sleep para servidores on-demand.</p>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Servidor</th>
          <th>Tipo</th>
          <th>Estado</th>
          <th>On-demand</th>
          <th>Último error</th>
          <th>Acciones</th>
        </tr>
      </thead>
      <tbody>
        ${body}
      </tbody>
    </table>
  </div>
</section>`;
}

export function createManagerUpstreamsRoutes(options: ManagerUpstreamsOptions): Router {
  const { store, supervisor, watcher } = options;
  const router = Router();

  router.get('/', (req, res) => {
    const csrf = String(res.locals.managerCsrf ?? '');
    const rows = upstreamStatus(store, watcher.current);
    const banner = buildBanner(req.query as Record<string, unknown>);
    const content = `${renderUpstreamsSection(rows, csrf)}\n${renderServersSection(options, csrf)}`;
    res.type('html').send(
      renderManagerPage({
        title: 'Servidores & Upstreams',
        activeTab: 'upstreams',
        csrf,
        banner,
        content
      })
    );
  });

  router.post('/:server/login', (req, res) => {
    return handleLogin(String(req.params.server), res);
  });

  async function handleLogin(serverName: string, res: import('express').Response): Promise<void> {
    try {
      const auth = resolveUpstreamAuth(options, serverName);
      const { authorizationUrl } = await startUpstreamLogin(store, auth, { from: 'manager' });
      res.redirect(303, authorizationUrl);
    } catch (error) {
      if (error instanceof UpstreamCommandError) {
        const status = error.message.includes('Unknown server') ? 404 : 400;
        res
          .status(status)
          .type('html')
          .send(renderManagerMessagePage('No se pudo iniciar login', logSafe(error.message, 200), '/manager/upstreams', 'Volver a Servidores & Upstreams'));
        return;
      }
      console.error(`mcp-hub: manager upstream login start failed for ${logSafe(serverName)}: ${logSafe((error as Error).message)}`);
      res.redirect(303, `/manager/upstreams?err=exchange_failed&server=${encodeURIComponent(serverName)}`);
    }
  }

  router.post('/:server/refresh', (req, res) => {
    return handleRefresh(String(req.params.server), res);
  });

  async function handleRefresh(serverName: string, res: import('express').Response): Promise<void> {
    try {
      const auth = resolveUpstreamAuth(options, serverName);
      await auth.prepare({ force: true });
      supervisor.get(serverName)?.reauthorize();
      res.redirect(303, `/manager/upstreams?ok=${encodeURIComponent(serverName)}&action=refresh`);
    } catch (error) {
      if (error instanceof UpstreamCommandError) {
        res.redirect(303, `/manager/upstreams?err=unknown_server&server=${encodeURIComponent(serverName)}`);
        return;
      }
      console.error(`mcp-hub: manager upstream refresh failed for ${logSafe(serverName)}: ${logSafe((error as Error).message)}`);
      res.redirect(303, `/manager/upstreams?err=refresh_failed&server=${encodeURIComponent(serverName)}`);
    }
  }

  router.post('/:server/logout', (req, res) => {
    return handleLogout(String(req.params.server), res);
  });

  async function handleLogout(serverName: string, res: import('express').Response): Promise<void> {
    try {
      const auth = resolveUpstreamAuth(options, serverName);
      const problems = await auth.revokeRemotely();
      for (const problem of problems) {
        console.warn(`mcp-hub: manager upstream revoke warning for ${logSafe(serverName)}: ${logSafe(problem)}`);
      }
      store.forgetUpstreamCredentials(serverName);
      const warnSuffix = problems.length > 0 ? '&warn=revoke_partial' : '';
      res.redirect(303, `/manager/upstreams?ok=${encodeURIComponent(serverName)}&action=logout${warnSuffix}`);
    } catch (error) {
      if (error instanceof UpstreamCommandError) {
        res.redirect(303, `/manager/upstreams?err=unknown_server&server=${encodeURIComponent(serverName)}`);
        return;
      }
      console.error(`mcp-hub: manager upstream logout failed for ${logSafe(serverName)}: ${logSafe((error as Error).message)}`);
      res.redirect(303, `/manager/upstreams?err=logout_failed&server=${encodeURIComponent(serverName)}`);
    }
  }

  return router;
}

export function createManagerServerLifecycleRoutes(options: ManagerUpstreamsOptions): Router {
  const { supervisor } = options;
  const router = Router();

  router.post('/:server/wake', (req, res) => {
    return handleWake(String(req.params.server), res);
  });

  async function handleWake(serverName: string, res: import('express').Response): Promise<void> {
    const managed = supervisor.get(serverName);
    if (!managed) {
      res
        .status(404)
        .type('html')
        .send(renderManagerMessagePage('Servidor no encontrado', `No existe el servidor "${logSafe(serverName, 80)}".`, '/manager/upstreams', 'Volver a Servidores & Upstreams'));
      return;
    }
    if (!managed.onDemand) {
      res.redirect(303, `/manager/upstreams?err=not_on_demand&server=${encodeURIComponent(serverName)}`);
      return;
    }
    try {
      await managed.wake();
      res.redirect(303, `/manager/upstreams?ok=${encodeURIComponent(serverName)}&action=wake`);
    } catch (error) {
      console.error(`mcp-hub: manager wake failed for ${logSafe(serverName)}: ${logSafe((error as Error).message)}`);
      res.redirect(303, `/manager/upstreams?err=wake_failed&server=${encodeURIComponent(serverName)}`);
    }
  }

  router.post('/:server/sleep', (req, res) => {
    return handleSleep(String(req.params.server), res);
  });

  async function handleSleep(serverName: string, res: import('express').Response): Promise<void> {
    const managed = supervisor.get(serverName);
    if (!managed) {
      res
        .status(404)
        .type('html')
        .send(renderManagerMessagePage('Servidor no encontrado', `No existe el servidor "${logSafe(serverName, 80)}".`, '/manager/upstreams', 'Volver a Servidores & Upstreams'));
      return;
    }
    if (!managed.onDemand) {
      res.redirect(303, `/manager/upstreams?err=not_on_demand&server=${encodeURIComponent(serverName)}`);
      return;
    }
    try {
      await managed.sleep();
      res.redirect(303, `/manager/upstreams?ok=${encodeURIComponent(serverName)}&action=sleep`);
    } catch (error) {
      console.error(`mcp-hub: manager sleep failed for ${logSafe(serverName)}: ${logSafe((error as Error).message)}`);
      res.redirect(303, `/manager/upstreams?err=sleep_failed&server=${encodeURIComponent(serverName)}`);
    }
  }

  return router;
}
