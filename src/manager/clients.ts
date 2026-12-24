import { Router } from 'express';

import { isClientIdMetadataUrl } from '../auth/cimd.js';
import { escapeHtml } from '../auth/page.js';
import type { AuthStore, ClientApproval, ClientLifecycle } from '../auth/store.js';
import { clampDisplayName } from '../auth/text.js';
import type { OAuthClientInformationFull } from '@modelcontextprotocol/server';
import type { ClientActivityLog } from './activity.js';
import { renderBadge, renderManagerMessagePage, renderManagerPage } from './layout.js';
import type { ManagerBanner, ManagerBadgeTone } from './layout.js';

export interface ManagerClientsRouterOptions {
  store: AuthStore;
  activity?: ClientActivityLog;
}

type ClientOrigin = 'cimd' | 'static' | 'dcr';

interface ClientRow {
  clientId: string;
  displayName: string;
  alias?: string;
  clientName?: string;
  origin: ClientOrigin;
  operatorManaged: boolean;
  client?: OAuthClientInformationFull;
  approval?: ClientApproval;
  lifecycle?: ClientLifecycle;
  revokedBefore?: number;
  lastActiveAtMs?: number;
  artifacts: { refreshTokens: number; grants: number; accessTokens: number };
  unlockCount: number;
}

function paramString(value: string | string[] | undefined): string {
  if (Array.isArray(value)) return value[0] ?? '';
  return value ?? '';
}

function classifyOrigin(clientId: string, lifecycle: ClientLifecycle | undefined): ClientOrigin {
  if (isClientIdMetadataUrl(clientId)) return 'cimd';
  return lifecycle?.operatorManaged ? 'static' : 'dcr';
}

function originLabel(origin: ClientOrigin): string {
  if (origin === 'cimd') return 'CIMD';
  if (origin === 'static') return 'Static';
  return 'DCR';
}

function formatDate(epochMs: number | undefined): string {
  if (epochMs === undefined || !Number.isFinite(epochMs)) return '—';
  return new Date(epochMs).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

function statusBadge(row: ClientRow): { label: string; tone: ManagerBadgeTone } {
  if (row.approval) return { label: 'Aprobado', tone: 'ok' };
  if (row.revokedBefore !== undefined) return { label: 'Revocado', tone: 'danger' };
  return { label: 'Pendiente', tone: 'warn' };
}

function buildClientRow(
  clientId: string,
  store: AuthStore,
  clients: Record<string, OAuthClientInformationFull>,
  approvals: Record<string, ClientApproval>,
  lifecycles: Record<string, ClientLifecycle>,
  aliases: Record<string, string>,
  unlockCounts: Map<string, number>,
  activity?: ClientActivityLog
): ClientRow {
  const client = clients[clientId];
  const approval = approvals[clientId];
  const lifecycle = lifecycles[clientId];
  const alias = aliases[clientId];
  const revokedBefore = store.getRevokedBefore(clientId);
  const latestEvent = activity?.latest(clientId);
  const lifecycleMs = lifecycle ? lifecycle.lastActiveAt * 1000 : undefined;
  const lastActiveAtMs =
    latestEvent && lifecycleMs !== undefined
      ? Math.max(latestEvent.timestamp, lifecycleMs)
      : (latestEvent?.timestamp ?? lifecycleMs);

  return {
    clientId,
    displayName: alias ?? client?.client_name ?? approval?.clientName ?? clientId,
    ...(alias ? { alias } : {}),
    ...(client?.client_name ? { clientName: client.client_name } : approval?.clientName ? { clientName: approval.clientName } : {}),
    origin: classifyOrigin(clientId, lifecycle),
    operatorManaged: lifecycle?.operatorManaged === true,
    ...(client ? { client } : {}),
    ...(approval ? { approval } : {}),
    ...(lifecycle ? { lifecycle } : {}),
    ...(revokedBefore !== undefined ? { revokedBefore } : {}),
    ...(lastActiveAtMs !== undefined ? { lastActiveAtMs } : {}),
    artifacts: store.countActiveClientArtifacts(clientId),
    unlockCount: unlockCounts.get(clientId) ?? 0
  };
}

function collectClients(store: AuthStore, activity?: ClientActivityLog): ClientRow[] {
  const clients = store.listClients();
  const approvals = store.listApprovals();
  const lifecycles = store.listClientLifecycles();
  const aliases = store.listClientAliases();
  const unlockCounts = new Map<string, number>();
  for (const grant of store.unlockGrants()) {
    unlockCounts.set(grant.clientId, (unlockCounts.get(grant.clientId) ?? 0) + 1);
  }
  const ids = new Set([...Object.keys(clients), ...Object.keys(approvals)]);
  const rows = [...ids].map(id => buildClientRow(id, store, clients, approvals, lifecycles, aliases, unlockCounts, activity));
  rows.sort((a, b) => a.displayName.localeCompare(b.displayName, 'es'));
  return rows;
}

function bannerFromQuery(query: Record<string, unknown>): ManagerBanner | undefined {
  const msg = typeof query.msg === 'string' ? query.msg : undefined;
  switch (msg) {
    case 'renamed':
      return { tone: 'ok', message: 'Alias actualizado correctamente.' };
    case 'alias_cleared':
      return { tone: 'info', message: 'Alias eliminado; se muestra el nombre original del cliente.' };
    case 'revoked': {
      const tokens = typeof query.tokens === 'string' ? query.tokens : '0';
      const unlocks = typeof query.unlocks === 'string' ? query.unlocks : '0';
      return {
        tone: 'warn',
        message: `Acceso revocado (${tokens} refresh token(s) y ${unlocks} unlock(s) invalidados). El registro se conserva para futura reautorización.`
      };
    }
    case 'deleted':
      return { tone: 'ok', message: 'Cliente eliminado definitivamente.' };
    case 'pruned': {
      const pending = typeof query.pending === 'string' ? query.pending : '0';
      const inactive = typeof query.inactive === 'string' ? query.inactive : '0';
      return {
        tone: 'ok',
        message: `Limpieza completada: ${pending} pendiente(s) y ${inactive} inactivo(s) eliminados.`
      };
    }
    default:
      return undefined;
  }
}

export function createClientsRouter(options: ManagerClientsRouterOptions): Router {
  const { store, activity } = options;
  const router = Router();

  const resolveClient = (clientId: string): ClientRow | undefined => {
    const clients = store.listClients();
    const approvals = store.listApprovals();
    if (!clients[clientId] && !approvals[clientId]) return undefined;
    const lifecycles = store.listClientLifecycles();
    const aliases = store.listClientAliases();
    const unlockCounts = new Map<string, number>();
    for (const grant of store.unlockGrants()) {
      unlockCounts.set(grant.clientId, (unlockCounts.get(grant.clientId) ?? 0) + 1);
    }
    return buildClientRow(clientId, store, clients, approvals, lifecycles, aliases, unlockCounts, activity);
  };

  router.get('/', (req, res) => {
    const csrf = String(res.locals.managerCsrf ?? '');
    const rows = collectClients(store, activity);
    const prunePlan = store.planClientPrune();
    const totalPrune = prunePlan.pending.length + prunePlan.inactive.length;
    const banner = bannerFromQuery(req.query as Record<string, unknown>);

    const tableRows =
      rows.length === 0
        ? `<tr><td colspan="7" class="muted">No hay clientes OAuth registrados ni aprobados todavía.</td></tr>`
        : rows
            .map(row => {
              const status = statusBadge(row);
              const encodedId = encodeURIComponent(row.clientId);
              const originalLine =
                row.alias && row.clientName ? `<div class="stat-sub">Original: ${escapeHtml(row.clientName)}</div>` : '';
              return `<tr>
  <td>
    <a href="/manager/clients/${encodedId}"><strong>${escapeHtml(row.displayName)}</strong></a>
    ${originalLine}
    <div class="stat-sub"><code>${escapeHtml(row.clientId)}</code></div>
  </td>
  <td>
    ${renderBadge(originLabel(row.origin), row.origin === 'cimd' ? 'accent' : 'muted')}
    ${row.operatorManaged ? ` ${renderBadge('Operador', 'muted')}` : ''}
  </td>
  <td>${renderBadge(status.label, status.tone)}</td>
  <td class="stat-sub">${escapeHtml(formatDate(row.lastActiveAtMs))}</td>
  <td class="stat-sub">${row.artifacts.refreshTokens} RT · ${row.artifacts.grants} G</td>
  <td class="stat-sub">${row.unlockCount > 0 ? renderBadge(`${row.unlockCount} activo${row.unlockCount === 1 ? '' : 's'}`, 'warn') : '0'}</td>
  <td>
    <div class="row-actions">
      <a class="btn btn-secondary" href="/manager/clients/${encodedId}">Detalle</a>
      <a class="btn btn-secondary" href="/manager/bulk-unlock?client=${encodedId}">Unlocks</a>
    </div>
  </td>
</tr>`;
            })
            .join('\n');

    const content = `
<section class="card">
  <div class="topbar" style="margin-bottom:0.6rem">
    <div>
      <h2>Clientes OAuth (${rows.length})</h2>
      <p style="margin-bottom:0">Clientes DCR, Static y CIMD. Hacé clic en un cliente para editar su alias, revisar actividad o revocar acceso.</p>
    </div>
    <form method="post" action="/manager/clients/prune">
      <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
      <button class="btn btn-secondary" type="submit"${totalPrune === 0 ? ' disabled' : ''}>Limpiar inactivos (${prunePlan.pending.length} pend. / ${prunePlan.inactive.length} inact.)</button>
    </form>
  </div>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Cliente</th>
          <th>Origen</th>
          <th>Estado</th>
          <th>Última actividad</th>
          <th>Sesiones</th>
          <th>Unlocks</th>
          <th>Acciones</th>
        </tr>
      </thead>
      <tbody>
        ${tableRows}
      </tbody>
    </table>
  </div>
</section>`;

    res.type('html').send(
      renderManagerPage({
        title: 'Clientes OAuth',
        activeTab: 'clients',
        csrf,
        ...(banner ? { banner } : {}),
        content
      })
    );
  });

  router.post('/prune', (_req, res) => {
    const result = store.pruneClients();
    res.redirect(303, `/manager/clients?msg=pruned&pending=${result.pending.length}&inactive=${result.inactive.length}`);
  });

  router.get('/:id', (req, res) => {
    const clientId = paramString(req.params.id);
    const row = resolveClient(clientId);
    if (!row) {
      res.status(404).type('html').send(renderManagerMessagePage('Cliente no encontrado', `No existe un cliente OAuth con id "${clientId}".`, '/manager/clients', 'Volver a clientes'));
      return;
    }

    const csrf = String(res.locals.managerCsrf ?? '');
    const encodedId = encodeURIComponent(clientId);
    const status = statusBadge(row);
    const banner = bannerFromQuery(req.query as Record<string, unknown>);
    const issuedAtMs = row.client?.client_id_issued_at ? row.client.client_id_issued_at * 1000 : undefined;
    const approvedAtMs = row.approval ? row.approval.approvedAt * 1000 : undefined;
    const redirectUris = [...new Set([...(row.client?.redirect_uris ?? []), ...(row.approval?.redirectUris ?? [])])];
    const resources = row.approval?.resources ?? [];
    const activeUnlocks = store.unlockGrants().filter(g => g.clientId === clientId);
    const events = activity?.list(clientId, 50) ?? [];

    const activityRows =
      events.length === 0
        ? `<tr><td colspan="5" class="muted">Sin actividad reciente registrada en memoria.</td></tr>`
        : events
            .map(ev => {
              const tone: ManagerBadgeTone = ev.outcome === 'ok' ? 'ok' : ev.outcome === 'denied' ? 'warn' : 'danger';
              return `<tr>
  <td class="stat-sub">${escapeHtml(formatDate(ev.timestamp))}</td>
  <td>${renderBadge(ev.type, 'muted')}</td>
  <td>${ev.resource ? `<code>${escapeHtml(ev.resource)}</code>` : '<span class="muted">—</span>'}</td>
  <td>${renderBadge(ev.outcome, tone)}</td>
  <td class="stat-sub">${escapeHtml(ev.ip ?? '—')}${ev.userAgent ? ` · ${escapeHtml(ev.userAgent)}` : ''}</td>
</tr>`;
            })
            .join('\n');

    const content = `
<div class="row-actions" style="margin-bottom:0.9rem">
  <a class="btn btn-secondary" href="/manager/clients">← Volver a clientes</a>
  <a class="btn" href="/manager/bulk-unlock?client=${encodedId}">Unlocks en masa para este cliente</a>
</div>

<section class="card" style="margin-bottom:1rem">
  <div class="row-actions" style="margin-bottom:0.4rem">
    ${renderBadge(originLabel(row.origin), row.origin === 'cimd' ? 'accent' : 'muted')}
    ${renderBadge(status.label, status.tone)}
    ${row.operatorManaged ? renderBadge('operatorManaged', 'muted') : ''}
  </div>
  <h2>${escapeHtml(row.displayName)}</h2>
  <p style="margin-bottom:0.9rem"><code>${escapeHtml(row.clientId)}</code>${row.clientName ? ` · Nombre OAuth original: <strong>${escapeHtml(row.clientName)}</strong>` : ''}</p>

  <form method="post" action="/manager/clients/${encodedId}/rename" class="row-actions" style="align-items:flex-end">
    <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
    <div style="flex:1; min-width:220px">
      <label class="field-label" for="alias" style="margin-top:0">Alias legible del operador</label>
      <input id="alias" name="alias" type="text" maxlength="100" value="${escapeHtml(row.alias ?? '')}" placeholder="Ej: ChatGPT personal, Claude trabajo…">
    </div>
    <button class="btn" type="submit">Guardar alias</button>
  </form>
</section>

<div class="grid">
  <section class="card">
    <div class="stat-sub">Emisión (client_id_issued_at)</div>
    <div style="font-size:0.95rem; font-weight:600; margin-top:0.35rem">${escapeHtml(formatDate(issuedAtMs))}</div>
    <div class="stat-sub mt-1">Aprobación (approvedAt)</div>
    <div style="font-size:0.95rem; font-weight:600; margin-top:0.2rem">${escapeHtml(formatDate(approvedAtMs))}</div>
  </section>
  <section class="card">
    <div class="stat-sub">Última actividad (lastActiveAt)</div>
    <div style="font-size:0.95rem; font-weight:600; margin-top:0.35rem">${escapeHtml(formatDate(row.lastActiveAtMs))}</div>
    <div class="stat-sub mt-1">Revocado antes de (revokedBefore)</div>
    <div style="font-size:0.95rem; font-weight:600; margin-top:0.2rem">${escapeHtml(formatDate(row.revokedBefore))}</div>
  </section>
  <section class="card">
    <div class="stat-sub">Sesiones / Artifacts activos</div>
    <div class="stat" style="font-size:1.35rem">${row.artifacts.refreshTokens} RT · ${row.artifacts.grants} G · ${row.artifacts.accessTokens} AT</div>
    <div class="stat-sub">${activeUnlocks.length} unlock${activeUnlocks.length === 1 ? '' : 's'} vigente${activeUnlocks.length === 1 ? '' : 's'}</div>
  </section>
</div>

<section class="card" style="margin-bottom:1rem">
  <h2>Alcance aprobado</h2>
  <p style="margin-bottom:0.5rem"><strong>Recursos (approvedResources):</strong> ${
    resources.length > 0 ? resources.map(r => `<code>${escapeHtml(r)}</code>`).join(', ') : '<span class="muted">Ninguno registrado</span>'
  }</p>
  <p style="margin-bottom:0"><strong>Redirect URIs:</strong> ${
    redirectUris.length > 0 ? redirectUris.map(u => `<code>${escapeHtml(u)}</code>`).join(', ') : '<span class="muted">Ninguna registrada</span>'
  }</p>
</section>

<section class="card" style="margin-bottom:1rem">
  <h2>Actividad reciente (en memoria)</h2>
  <p>Últimos ${events.length} evento(s) registrados por el ring buffer (sin persistencia en disco).</p>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Fecha</th>
          <th>Tipo</th>
          <th>Recurso / Servidor</th>
          <th>Resultado</th>
          <th>IP / User-Agent</th>
        </tr>
      </thead>
      <tbody>
        ${activityRows}
      </tbody>
    </table>
  </div>
</section>

<section class="card">
  <h2>Acciones destructivas</h2>
  <p><strong>Revocar</strong> invalida de inmediato refresh tokens, access tokens y unlocks previos, conservando el registro. <strong>Eliminar</strong> borra también el registro y su alias.</p>
  <div class="row-actions">
    <form method="post" action="/manager/clients/${encodedId}/revoke">
      <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
      <button class="btn btn-secondary" type="submit">Revocar acceso</button>
    </form>
    <form method="post" action="/manager/clients/${encodedId}/delete">
      <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
      <button class="btn btn-danger" type="submit">Eliminar cliente</button>
    </form>
  </div>
</section>`;

    res.type('html').send(
      renderManagerPage({
        title: row.displayName,
        activeTab: 'clients',
        csrf,
        ...(banner ? { banner } : {}),
        content
      })
    );
  });

  router.post('/:id/rename', (req, res) => {
    const clientId = paramString(req.params.id);
    if (!resolveClient(clientId)) {
      res.status(404).type('html').send(renderManagerMessagePage('Cliente no encontrado', `No existe un cliente OAuth con id "${clientId}".`, '/manager/clients', 'Volver a clientes'));
      return;
    }
    const rawAlias = (req.body as Record<string, unknown> | undefined)?.alias;
    const trimmed = typeof rawAlias === 'string' ? rawAlias.trim() : '';
    if (trimmed.length === 0) {
      store.setClientAlias(clientId, undefined);
      res.redirect(303, `/manager/clients/${encodeURIComponent(clientId)}?msg=alias_cleared`);
      return;
    }
    store.setClientAlias(clientId, clampDisplayName(trimmed));
    res.redirect(303, `/manager/clients/${encodeURIComponent(clientId)}?msg=renamed`);
  });

  router.post('/:id/revoke', (req, res) => {
    const clientId = paramString(req.params.id);
    if (!resolveClient(clientId)) {
      res.status(404).type('html').send(renderManagerMessagePage('Cliente no encontrado', `No existe un cliente OAuth con id "${clientId}".`, '/manager/clients', 'Volver a clientes'));
      return;
    }
    const result = store.revokeClientAccess(clientId);
    const unlockedEnded = store.revokeUnlockGrants({ clientId });
    res.redirect(
      303,
      `/manager/clients/${encodeURIComponent(clientId)}?msg=revoked&tokens=${result.refreshTokens}&unlocks=${unlockedEnded}`
    );
  });

  router.post('/:id/delete', (req, res) => {
    const clientId = paramString(req.params.id);
    if (!resolveClient(clientId)) {
      res.status(404).type('html').send(renderManagerMessagePage('Cliente no encontrado', `No existe un cliente OAuth con id "${clientId}".`, '/manager/clients', 'Volver a clientes'));
      return;
    }
    store.revokeUnlockGrants({ clientId });
    store.deleteClient(clientId);
    activity?.clear(clientId);
    res.redirect(303, '/manager/clients?msg=deleted');
  });

  return router;
}
