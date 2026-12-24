import { Router } from 'express';

import { escapeHtml } from '../auth/page.js';
import type { AuthStore, UnlockGrant } from '../auth/store.js';
import { escapeInvisibles, logSafe } from '../auth/text.js';
import type { ConfigWatcher } from '../config.js';
import { durationChoices } from '../unlock/policy.js';
import type { UnlockPolicy } from '../unlock/policy.js';
import { renderBadge, renderManagerPage } from './layout.js';
import type { ManagerBanner } from './layout.js';

export interface BulkUnlockRouterOptions {
  store: AuthStore;
  watcher: ConfigWatcher;
  /** Optional override for resolving a server's active unlock policy. */
  policyFor?: (server: string) => UnlockPolicy | undefined;
  /** Optional override for listing lockable servers. */
  lockedServers?: () => string[];
  /** Called once after a bulk unlock or lock mutation completes. */
  poke?: () => void;
}

const esc = (value: string): string => escapeHtml(escapeInvisibles(value));

const BULK_STYLE = `<style>
  .bulk-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 1rem; margin-bottom: 1rem; }
  .bulk-section-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.5rem; margin-bottom: 0.65rem; }
  .bulk-section-head h2 { margin: 0; }
  .bulk-list { display: flex; flex-direction: column; gap: 0.45rem; max-height: 22rem; overflow-y: auto; padding-right: 0.25rem; }
  .bulk-item { display: flex; align-items: flex-start; gap: 0.55rem; padding: 0.55rem 0.65rem; border: 1px solid var(--line); border-radius: 8px; background: var(--surface); cursor: pointer; }
  .bulk-item input[type=checkbox] { margin-top: 0.2rem; flex-shrink: 0; width: 1rem; height: 1rem; accent-color: var(--accent); }
  .bulk-item-body { display: flex; flex-direction: column; gap: 0.2rem; min-width: 0; flex: 1; }
  .bulk-item-title { font-size: 0.88rem; font-weight: 600; word-break: break-word; }
  .bulk-item-meta { display: flex; flex-wrap: wrap; gap: 0.35rem; align-items: center; font-size: 0.78rem; color: var(--muted); }
  .bulk-controls { display: grid; grid-template-columns: minmax(180px, 280px) 1fr; gap: 1rem; align-items: end; }
  .bulk-preview { padding: 0.75rem 0.9rem; border-radius: 8px; border: 1px solid var(--line); background: var(--surface); font-size: 0.9rem; }
  .bulk-preview strong { color: var(--text); }
  .bulk-capped { color: var(--warn); font-size: 0.82rem; margin-top: 0.4rem; }
  .bulk-actions { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; margin-top: 1rem; }
  .bulk-btn-sm { padding: 0.25rem 0.55rem; font-size: 0.76rem; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  @media (max-width: 680px) {
    .bulk-controls { grid-template-columns: 1fr; }
  }
</style>`;

function asStringList(raw: unknown): string[] {
  const values = Array.isArray(raw) ? raw : typeof raw === 'string' ? [raw] : [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const value of values) {
    if (typeof value !== 'string') continue;
    const trimmed = value.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

function shortId(id: string): string {
  return id.length <= 16 ? id : `${id.slice(0, 12)}…`;
}

export function formatDurationEs(minutes: number): string {
  if (minutes < 60) return `${minutes} min`;
  if (minutes >= 1440 && minutes % 1440 === 0) {
    const days = minutes / 1440;
    return days === 1 ? '1 día' : `${days} días`;
  }
  if (minutes % 60 === 0) {
    const hours = minutes / 60;
    return hours === 1 ? '1 hora' : `${hours} horas`;
  }
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  return `${hours} h ${rest} min`;
}

function parsePositiveMinutes(raw: unknown): number | undefined {
  const value = Array.isArray(raw) ? raw[0] : raw;
  if (typeof value !== 'string' || !/^\d{1,6}$/.test(value.trim())) return undefined;
  const parsed = Number(value.trim());
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
}

function buildQueryHref(clients: readonly string[], servers: readonly string[], duration?: number): string {
  const params = new URLSearchParams();
  for (const client of clients) params.append('client', client);
  for (const server of servers) params.append('server', server);
  if (duration !== undefined) params.set('duration', String(duration));
  const qs = params.toString();
  return qs ? `/manager/bulk-unlock?${qs}` : '/manager/bulk-unlock';
}

function bannerFromQuery(query: Record<string, unknown>): ManagerBanner | undefined {
  const status = typeof query.status === 'string' ? query.status : undefined;
  if (!status) return undefined;
  if (status === 'error') {
    const msg = typeof query.msg === 'string' && query.msg.trim() ? query.msg.trim() : 'No se pudo aplicar la acción en masa.';
    return { tone: 'error', message: msg };
  }
  if (status !== 'ok') return undefined;

  const action = query.action;
  if (action === 'lock') {
    const revoked = Number(query.revoked ?? 0);
    return {
      tone: revoked > 0 ? 'ok' : 'info',
      message:
        revoked > 0
          ? `Se revocaron ${revoked} unlock${revoked === 1 ? '' : 's'} en una operación atómica.`
          : 'No había unlocks vigentes para los pares seleccionados.'
    };
  }

  const created = Number(query.created ?? 0);
  const renewed = Number(query.renewed ?? 0);
  const capped = typeof query.capped === 'string' && query.capped.trim() ? query.capped.trim().split(',').filter(Boolean) : [];
  const parts: string[] = [];
  if (created > 0) parts.push(`${created} creado${created === 1 ? '' : 's'}`);
  if (renewed > 0) parts.push(`${renewed} renovado${renewed === 1 ? '' : 's'}`);
  const summary = parts.length > 0 ? parts.join(', ') : '0 cambios';
  if (capped.length > 0) {
    return {
      tone: 'warn',
      message: `Unlocks aplicados (${summary}). Tope máximo aplicado en: ${capped.join(', ')}.`
    };
  }
  return {
    tone: 'ok',
    message: `Unlocks aplicados (${summary}) en una sola escritura atómica.`
  };
}

export function createBulkUnlockRouter(options: BulkUnlockRouterOptions): Router {
  const { store, watcher, poke } = options;
  const router = Router();

  const policyFor = options.policyFor ?? ((server: string) => watcher.current.get(server)?.unlock);
  const lockedServers =
    options.lockedServers ??
    (() =>
      [...watcher.current.entries()]
        .filter(([, cfg]) => cfg.unlock !== undefined)
        .map(([name]) => name)
        .toSorted());

  const collectLockable = () =>
    lockedServers().flatMap(server => {
      const policy = policyFor(server);
      return policy ? [{ server, policy }] : [];
    });

  const renderPage = (input: {
    csrf: string;
    selectedClients: string[];
    selectedServers: string[];
    requestedDuration?: number;
    banner?: ManagerBanner;
  }): string => {
    const approvals = store.listApprovals();
    const approvedClients = Object.entries(approvals)
      .map(([clientId, approval]) => ({ clientId, approval }))
      .toSorted((a, b) => (a.approval.clientName ?? a.clientId).localeCompare(b.approval.clientName ?? b.clientId));
    const approvedIds = new Set(approvedClients.map(entry => entry.clientId));

    const lockable = collectLockable();
    const lockableIds = new Set(lockable.map(entry => entry.server));

    const selectedClients = input.selectedClients.filter(id => approvedIds.has(id));
    const selectedServers = input.selectedServers.filter(name => lockableIds.has(name));
    const selectedClientSet = new Set(selectedClients);
    const selectedServerSet = new Set(selectedServers);

    const liveGrants = store.unlockGrants();
    const grantsByClient = new Map<string, number>();
    const grantsByServer = new Map<string, number>();
    for (const grant of liveGrants) {
      grantsByClient.set(grant.clientId, (grantsByClient.get(grant.clientId) ?? 0) + 1);
      grantsByServer.set(grant.server, (grantsByServer.get(grant.server) ?? 0) + 1);
    }

    const allDurations = [
      ...new Set(
        lockable.flatMap(entry =>
          durationChoices(entry.policy, false).filter((choice): choice is number => choice !== 'once')
        )
      )
    ].toSorted((a, b) => a - b);

    const relevantPolicies =
      selectedServers.length > 0
        ? lockable.filter(entry => selectedServerSet.has(entry.server))
        : lockable;
    const defaultMaxMinutes = relevantPolicies.reduce((max, entry) => Math.max(max, entry.policy.maxMinutes), 0);
    const selectedDuration =
      input.requestedDuration !== undefined && allDurations.includes(input.requestedDuration)
        ? input.requestedDuration
        : defaultMaxMinutes > 0 && allDurations.includes(defaultMaxMinutes)
          ? defaultMaxMinutes
          : allDurations.at(-1);

    const totalGrants = selectedServers.length * selectedClients.length;
    const cappedServers =
      selectedDuration !== undefined
        ? lockable
            .filter(entry => selectedServerSet.has(entry.server) && selectedDuration > entry.policy.maxMinutes)
            .map(entry => `${entry.server} (${formatDurationEs(entry.policy.maxMinutes)})`)
        : [];

    const allClientIds = approvedClients.map(entry => entry.clientId);
    const allServerIds = lockable.map(entry => entry.server);

    const clientRows =
      approvedClients.length === 0
        ? '<p class="muted">No hay clientes OAuth aprobados todavía.</p>'
        : approvedClients
            .map(({ clientId, approval }) => {
              const checked = selectedClientSet.has(clientId) ? ' checked' : '';
              const activeCount = grantsByClient.get(clientId) ?? 0;
              const displayName = approval.clientName?.trim() || 'Sin alias';
              return `<label class="bulk-item">
  <input type="checkbox" name="client" value="${esc(clientId)}"${checked}>
  <span class="bulk-item-body">
    <span class="bulk-item-title">${esc(displayName)}</span>
    <span class="bulk-item-meta">
      <span class="mono" title="${esc(clientId)}">${esc(shortId(clientId))}</span>
      ${activeCount > 0 ? renderBadge(`${activeCount} activo${activeCount === 1 ? '' : 's'}`, 'warn') : renderBadge('bloqueado', 'muted')}
    </span>
  </span>
</label>`;
            })
            .join('\n');

    const serverRows =
      lockable.length === 0
        ? '<p class="muted">No hay servidores con política <code>unlock</code> configurada.</p>'
        : lockable
            .map(({ server, policy }) => {
              const checked = selectedServerSet.has(server) ? ' checked' : '';
              const activeCount = grantsByServer.get(server) ?? 0;
              const modeBadge = policy.rolling ? renderBadge('rolling', 'accent') : renderBadge('fija', 'muted');
              const capBadge = renderBadge(`máx. ${formatDurationEs(policy.maxMinutes)}`, 'muted');
              return `<label class="bulk-item">
  <input type="checkbox" name="server" value="${esc(server)}"${checked}>
  <span class="bulk-item-body">
    <span class="bulk-item-title">${esc(server)}</span>
    <span class="bulk-item-meta">
      ${modeBadge}
      ${capBadge}
      ${activeCount > 0 ? renderBadge(`${activeCount} grant${activeCount === 1 ? '' : 's'}`, 'warn') : ''}
    </span>
  </span>
</label>`;
            })
            .join('\n');

    const durationOptions = allDurations
      .map(
        minutes =>
          `<option value="${minutes}"${minutes === selectedDuration ? ' selected' : ''}>${esc(formatDurationEs(minutes))}${minutes === defaultMaxMinutes ? ' (máximo)' : ''}</option>`
      )
      .join('\n');

    const cappedNotice =
      cappedServers.length > 0
        ? `<div class="bulk-capped">Se aplicará tope máximo en: ${esc(cappedServers.join(', '))}.</div>`
        : '';

    const disabledAttr = approvedClients.length === 0 || lockable.length === 0 ? ' disabled' : '';

    const content = `${BULK_STYLE}
<form method="post" action="/manager/bulk-unlock">
  <input type="hidden" name="csrf" value="${esc(input.csrf)}">
  <div class="bulk-grid">
    <section class="card">
      <div class="bulk-section-head">
        <h2>Clientes aprobados (${selectedClients.length}/${approvedClients.length})</h2>
        <div class="row-actions">
          <a class="btn btn-secondary bulk-btn-sm" href="${esc(buildQueryHref(allClientIds, selectedServers, selectedDuration))}">Todos</a>
          <a class="btn btn-secondary bulk-btn-sm" href="${esc(buildQueryHref([], selectedServers, selectedDuration))}">Ninguno</a>
        </div>
      </div>
      <div class="bulk-list">
        ${clientRows}
      </div>
    </section>
    <section class="card">
      <div class="bulk-section-head">
        <h2>Servidores bloqueables (${selectedServers.length}/${lockable.length})</h2>
        <div class="row-actions">
          <a class="btn btn-secondary bulk-btn-sm" href="${esc(buildQueryHref(selectedClients, allServerIds, selectedDuration))}">Todos</a>
          <a class="btn btn-secondary bulk-btn-sm" href="${esc(buildQueryHref(selectedClients, [], selectedDuration))}">Ninguno</a>
        </div>
      </div>
      <div class="bulk-list">
        ${serverRows}
      </div>
    </section>
  </div>

  <section class="card">
    <h2>Duración y vista previa</h2>
    <p>El máximo permitido se preselecciona por defecto. Cada servidor respeta su propio cap en <code>mcp.json</code> y los grants de ventana vigentes del mismo par servidor + cliente se renuevan sin duplicarse.</p>
    <div class="bulk-controls">
      <div>
        <label class="field-label" for="duration">Duración solicitada</label>
        <select id="duration" name="duration"${lockable.length === 0 ? ' disabled' : ''}>
          ${durationOptions || '<option value="">Sin duraciones disponibles</option>'}
        </select>
      </div>
      <div class="bulk-preview" role="status">
        Se aplicará a <strong>${selectedServers.length} servidor${selectedServers.length === 1 ? '' : 'es'}</strong> × <strong>${selectedClients.length} cliente${selectedClients.length === 1 ? '' : 's'}</strong> = <strong>${totalGrants} grant${totalGrants === 1 ? '' : 's'}</strong>
        ${cappedNotice}
      </div>
    </div>
    <div class="bulk-actions">
      <button class="btn" type="submit" name="action" value="unlock"${disabledAttr}>Desbloquear selección</button>
      <button class="btn btn-danger" type="submit" name="action" value="lock"${disabledAttr}>Bloquear selección</button>
      <button class="btn btn-secondary" type="submit" formaction="/manager/bulk-unlock" formmethod="get">Actualizar vista previa</button>
      <a class="btn btn-secondary" href="/manager/bulk-unlock">Limpiar</a>
    </div>
  </section>
</form>`;

    return renderManagerPage({
      title: 'Unlocks en masa',
      activeTab: 'bulk-unlock',
      csrf: input.csrf,
      content,
      ...(input.banner ? { banner: input.banner } : {})
    });
  };

  router.get('/', (req, res) => {
    const csrf = String(res.locals.managerCsrf ?? '');
    const selectedClients = asStringList(req.query.client);
    const selectedServers = asStringList(req.query.server);
    const requestedDuration = parsePositiveMinutes(req.query.duration);
    const banner = bannerFromQuery(req.query as Record<string, unknown>);

    res.type('html').send(
      renderPage({
        csrf,
        selectedClients,
        selectedServers,
        ...(requestedDuration !== undefined ? { requestedDuration } : {}),
        ...(banner ? { banner } : {})
      })
    );
  });

  router.post('/', (req, res) => {
    const csrf = String(res.locals.managerCsrf ?? '');
    const body = (req.body ?? {}) as Record<string, unknown>;
    const action = typeof body.action === 'string' ? body.action : '';
    const clients = asStringList(body.client);
    const servers = asStringList(body.server);
    const requestedDuration = parsePositiveMinutes(body.duration);

    const fail = (status: number, message: string) => {
      res.status(status).type('html').send(
        renderPage({
          csrf,
          selectedClients: clients,
          selectedServers: servers,
          ...(requestedDuration !== undefined ? { requestedDuration } : {}),
          banner: { tone: 'error', message }
        })
      );
    };

    if (action !== 'unlock' && action !== 'lock') {
      fail(400, 'Acción inválida. Usá Desbloquear selección o Bloquear selección.');
      return;
    }
    if (servers.length === 0 || clients.length === 0) {
      fail(400, 'Seleccioná al menos un servidor bloqueable y un cliente aprobado.');
      return;
    }

    const lockableSet = new Set(lockedServers());
    const policies = new Map<string, UnlockPolicy>();
    for (const server of servers) {
      const policy = lockableSet.has(server) ? policyFor(server) : undefined;
      if (!policy) {
        fail(400, `El servidor "${server}" no existe o no es bloqueable.`);
        return;
      }
      policies.set(server, policy);
    }

    for (const clientId of clients) {
      if (!store.getApproval(clientId)) {
        fail(400, `El cliente "${clientId}" no tiene una aprobación válida.`);
        return;
      }
    }

    if (action === 'lock') {
      const pairs = servers.flatMap(server => clients.map(clientId => ({ server, clientId })));
      const revoked = store.revokeUnlockGrantsBulk(pairs);
      poke?.();
      console.log(`mcp-hub: manager bulk lock revoked ${revoked} grant(s) across ${servers.length} server(s) x ${clients.length} client(s)`);
      const params = new URLSearchParams({
        status: 'ok',
        action: 'lock',
        revoked: String(revoked)
      });
      for (const client of clients) params.append('client', client);
      for (const server of servers) params.append('server', server);
      res.redirect(303, `/manager/bulk-unlock?${params.toString()}`);
      return;
    }

    if (requestedDuration === undefined) {
      fail(400, 'Elegí una duración válida en minutos.');
      return;
    }

    const now = Date.now();
    const existingWindowKeys = new Set(
      store
        .unlockGrants(now)
        .filter(grant => grant.kind === 'window' && grant.grantId === undefined)
        .map(grant => `${grant.server}\0${grant.clientId}`)
    );

    const cappedServers: string[] = [];
    const grants: UnlockGrant[] = [];
    let created = 0;
    let renewed = 0;

    for (const server of servers) {
      const policy = policies.get(server)!;
      const effectiveMinutes = Math.min(requestedDuration, policy.maxMinutes);
      if (requestedDuration > policy.maxMinutes) cappedServers.push(server);
      const ttlMs = effectiveMinutes * 60_000;
      for (const clientId of clients) {
        if (existingWindowKeys.has(`${server}\0${clientId}`)) renewed++;
        else created++;
        grants.push({
          server,
          clientId,
          kind: 'window',
          grantedAt: now,
          expiresAt: now + ttlMs,
          ...(policy.rolling ? { ttlMs } : {}),
          by: 'page'
        });
      }
    }

    store.addUnlockGrantsBulk(grants);
    poke?.();
    console.log(
      `mcp-hub: manager bulk unlock applied ${grants.length} grant(s) (${created} created, ${renewed} renewed) across ${servers.length} server(s) x ${clients.length} client(s)` +
        (cappedServers.length > 0 ? `; capped: ${logSafe(cappedServers.join(', '))}` : '')
    );

    const params = new URLSearchParams({
      status: 'ok',
      action: 'unlock',
      created: String(created),
      renewed: String(renewed),
      duration: String(requestedDuration)
    });
    if (cappedServers.length > 0) params.set('capped', cappedServers.join(','));
    for (const client of clients) params.append('client', client);
    for (const server of servers) params.append('server', server);
    res.redirect(303, `/manager/bulk-unlock?${params.toString()}`);
  });

  return router;
}
