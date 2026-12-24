import { Router } from 'express';

import { mintApiToken } from '../auth/api-tokens.js';
import { escapeHtml } from '../auth/page.js';
import type { AuthStore } from '../auth/store.js';
import { clampDisplayName } from '../auth/text.js';
import type { ConfigWatcher } from '../config.js';
import { renderBadge, renderManagerMessagePage, renderManagerPage } from './layout.js';
import type { ManagerBanner } from './layout.js';

export interface ManagerTokensRouterOptions {
  store: AuthStore;
  watcher: ConfigWatcher;
  externalUrl: string;
}

const RESOURCE_NAME_RE = /^[a-zA-Z0-9_-]+$/;

function paramString(value: string | string[] | undefined): string {
  if (Array.isArray(value)) return value[0] ?? '';
  return value ?? '';
}

function formatDate(epochSec: number): string {
  return new Date(epochSec * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

function bannerFromQuery(query: Record<string, unknown>): ManagerBanner | undefined {
  const msg = typeof query.msg === 'string' ? query.msg : undefined;
  if (msg === 'revoked') return { tone: 'ok', message: 'API token revocado correctamente.' };
  return undefined;
}

export function createTokensRouter(options: ManagerTokensRouterOptions): Router {
  const { store, watcher, externalUrl } = options;
  const router = Router();

  const renderPage = (
    csrf: string,
    extra: { banner?: ManagerBanner; minted?: { id: string; token: string; label: string; resource: string; expiresAt: number } } = {}
  ): string => {
    const nowSec = Math.floor(Date.now() / 1000);
    const tokens = Object.entries(store.listApiTokens()).toSorted(([, a], [, b]) => b.createdAt - a.createdAt);
    const serverNames = [...watcher.current.keys()].filter(name => RESOURCE_NAME_RE.test(name)).toSorted((a, b) => a.localeCompare(b));
    const resourceOptions = ['hub', ...serverNames]
      .map(name => `<option value="${escapeHtml(name)}">${escapeHtml(name === 'hub' ? 'hub (/hub)' : `${name} (/${name}/mcp)`)}</option>`)
      .join('\n          ');

    const mintedCard = extra.minted
      ? `<section class="card" style="margin-bottom:1rem; border-color:var(--warn)">
  <div class="row-actions" style="margin-bottom:0.4rem">${renderBadge('Copialo ahora · Se muestra una sola vez', 'warn')}</div>
  <h2>Token creado: ${escapeHtml(extra.minted.label)}</h2>
  <p>Recurso: <code>${escapeHtml(extra.minted.resource)}</code> · Expira: ${escapeHtml(formatDate(extra.minted.expiresAt))} · ID: <code>${escapeHtml(extra.minted.id)}</code></p>
  <pre style="background:var(--field); border:1px solid var(--line); border-radius:8px; padding:0.75rem; overflow-x:auto; user-select:all; margin:0"><code>${escapeHtml(extra.minted.token)}</code></pre>
</section>`
      : '';

    const rows =
      tokens.length === 0
        ? `<tr><td colspan="6" class="muted">No hay API tokens creados todavía.</td></tr>`
        : tokens
            .map(([id, record]) => {
              const expired = record.expiresAt <= nowSec;
              const encodedId = encodeURIComponent(id);
              return `<tr>
  <td><strong>${escapeHtml(record.label)}</strong><div class="stat-sub"><code>${escapeHtml(id)}</code></div></td>
  <td><code>${escapeHtml(record.resource)}</code></td>
  <td class="stat-sub">${escapeHtml(formatDate(record.createdAt))}</td>
  <td class="stat-sub">${escapeHtml(formatDate(record.expiresAt))}</td>
  <td>${expired ? renderBadge('Expirado', 'danger') : renderBadge('Vigente', 'ok')}</td>
  <td>
    <form method="post" action="/manager/tokens/${encodedId}/revoke">
      <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
      <button class="btn btn-danger" type="submit">Revocar</button>
    </form>
  </td>
</tr>`;
            })
            .join('\n');

    const content = `
${mintedCard}
<section class="card" style="margin-bottom:1rem">
  <h2>Crear API Token</h2>
  <p>Para clientes que no soportan OAuth (header <code>Authorization: Bearer …</code>). El JWT firmado se muestra una única vez al crearlo.</p>
  <form method="post" action="/manager/tokens" class="row-actions" style="align-items:flex-end">
    <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
    <div style="flex:1; min-width:180px">
      <label class="field-label" for="label" style="margin-top:0">Etiqueta</label>
      <input id="label" name="label" type="text" maxlength="100" placeholder="Ej: Gemini API prod">
    </div>
    <div style="flex:1; min-width:180px">
      <label class="field-label" for="resource" style="margin-top:0">Recurso</label>
      <select id="resource" name="resource" required>
        ${resourceOptions}
      </select>
    </div>
    <div style="width:120px">
      <label class="field-label" for="days" style="margin-top:0">Validez (días)</label>
      <input id="days" name="days" type="text" inputmode="numeric" value="90" pattern="[0-9]+" required>
    </div>
    <button class="btn" type="submit">Crear token</button>
  </form>
</section>

<section class="card">
  <h2>Tokens emitidos (${tokens.length})</h2>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Etiqueta / ID</th>
          <th>Recurso</th>
          <th>Creado</th>
          <th>Expira</th>
          <th>Estado</th>
          <th>Acción</th>
        </tr>
      </thead>
      <tbody>
        ${rows}
      </tbody>
    </table>
  </div>
</section>`;

    return renderManagerPage({
      title: 'API Tokens',
      activeTab: 'tokens',
      csrf,
      ...(extra.banner ? { banner: extra.banner } : {}),
      content
    });
  };

  router.get('/', (req, res) => {
    const csrf = String(res.locals.managerCsrf ?? '');
    const banner = bannerFromQuery(req.query as Record<string, unknown>);
    res.type('html').send(renderPage(csrf, banner ? { banner } : {}));
  });

  router.post('/', (req, res, next) => {
    const csrf = String(res.locals.managerCsrf ?? '');
    const body = (req.body ?? {}) as Record<string, unknown>;
    const resourceName = typeof body.resource === 'string' ? body.resource.trim() : '';
    if (!resourceName || !RESOURCE_NAME_RE.test(resourceName)) {
      res.status(400).type('html').send(
        renderPage(csrf, { banner: { tone: 'error', message: 'Recurso inválido. Seleccioná "hub" o un nombre de servidor válido.' } })
      );
      return;
    }
    const rawDays = typeof body.days === 'string' ? body.days.trim() : '90';
    const days = Number(rawDays);
    if (!Number.isSafeInteger(days) || days < 1 || days > 3650) {
      res.status(400).type('html').send(
        renderPage(csrf, { banner: { tone: 'error', message: 'La validez debe ser un entero entre 1 y 3650 días.' } })
      );
      return;
    }
    const rawLabel = typeof body.label === 'string' ? body.label.trim() : '';
    const label = rawLabel ? (clampDisplayName(rawLabel) ?? resourceName) : resourceName;
    const origin = new URL(externalUrl).origin;
    const resourceUrl = new URL(resourceName === 'hub' ? '/hub' : `/${resourceName}/mcp`, origin);

    mintApiToken(store, externalUrl, resourceUrl, days, label)
      .then(minted => {
        res.status(201).type('html').send(
          renderPage(csrf, {
            banner: { tone: 'ok', message: `Token "${label}" creado. Copialo ahora porque no se volverá a mostrar.` },
            minted: { ...minted, label, resource: resourceUrl.href }
          })
        );
      })
      .catch(next);
  });

  router.post('/:id/revoke', (req, res) => {
    const id = paramString(req.params.id);
    if (!store.revokeApiToken(id)) {
      res.status(404).type('html').send(renderManagerMessagePage('Token no encontrado', `No existe un API token con id "${id}".`, '/manager/tokens', 'Volver a tokens'));
      return;
    }
    res.redirect(303, '/manager/tokens?msg=revoked');
  });

  return router;
}
