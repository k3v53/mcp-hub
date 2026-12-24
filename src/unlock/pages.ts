import { escapeHtml, renderPage } from '../auth/page.js';
import { escapeInvisibles } from '../auth/text.js';
import type { UnlockGrant } from '../auth/store.js';
import type { UnlockDuration } from './policy.js';
import type { UnlockRequest } from './runtime.js';

const esc = (value: string): string => escapeHtml(escapeInvisibles(value));

export const PAGE_STYLE = `<style>
  .card { width: min(30rem, 92vw); }
  .card.wide { width: min(46rem, 94vw); }
  .code { font-family: ui-monospace, monospace; font-size: 1.6rem; letter-spacing: 0.15em; color: var(--text); margin: 0 0 1rem; }
  .args { white-space: pre-wrap; max-height: 14rem; overflow: auto; }
  .dash-head { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 0.5rem 1rem; margin-bottom: 0.25rem; }
  .dash-head h1 { margin: 0; }
  .dash-nav { display: flex; flex-wrap: wrap; gap: 0.65rem; font-size: 0.8rem; }
  .dash-nav a { color: var(--accent); text-decoration: none; }
  .dash-nav a:hover { text-decoration: underline; }
  .section-title { color: var(--muted); font-size: 0.75rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; margin: 1.25rem 0 0.5rem; }
  .pending-card { border: 1px solid var(--accent); border-radius: 10px; padding: 0.85rem; margin-bottom: 0.75rem; background: var(--field); }
  .pending-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.4rem; margin-bottom: 0.5rem; font-size: 0.9rem; }
  .pending-actions { display: flex; gap: 0.5rem; margin-top: 0.65rem; }
  .pending-actions button { width: auto; flex: 1; margin: 0; padding: 0.45rem 0.85rem; font-size: 0.9rem; }
  .client-group { border: 1px solid var(--line); border-radius: 10px; margin-bottom: 0.75rem; overflow: hidden; background: var(--field); }
  .client-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.5rem 0.75rem; padding: 0.65rem 0.85rem; border-bottom: 1px solid var(--line); }
  .client-id-wrap { display: flex; flex-direction: column; gap: 0.15rem; min-width: 0; flex: 1 1 12rem; }
  .client-name { font-size: 0.92rem; font-weight: 600; color: var(--text); overflow-wrap: anywhere; }
  .client-meta { font-size: 0.72rem; color: var(--muted); font-family: ui-monospace, monospace; overflow-wrap: anywhere; }
  .client-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 0.4rem; flex-shrink: 0; }
  .client-actions form { margin: 0; }
  .badge { display: inline-flex; align-items: center; padding: 0.12rem 0.48rem; border-radius: 999px; border: 1px solid var(--line); font-size: 0.72rem; color: var(--muted); white-space: nowrap; }
  .badge.accent { border-color: var(--accent); color: var(--text); }
  .btn-sm { display: inline-flex; align-items: center; justify-content: center; width: auto; margin: 0; padding: 0.3rem 0.65rem; border-radius: 7px; font-size: 0.78rem; line-height: 1.2; text-decoration: none; white-space: nowrap; cursor: pointer; box-sizing: border-box; }
  .btn-sm.link { border: 1px solid var(--line); background: transparent; color: var(--text); }
  .btn-sm.link:hover { border-color: var(--accent); }
  .btn-sm.danger { border: 1px solid var(--error); background: transparent; color: var(--error); }
  .btn-sm.danger:hover { background: color-mix(in srgb, var(--error) 14%, transparent); }
  .grant-row { display: flex; flex-wrap: wrap; gap: 0.4rem 0.75rem; align-items: center; justify-content: space-between; padding: 0.5rem 0.85rem; border-top: 1px solid var(--line); }
  .grant-row:first-of-type { border-top: 0; }
  .grant-info { display: flex; flex-wrap: wrap; align-items: center; gap: 0.35rem 0.55rem; font-size: 0.84rem; min-width: 0; flex: 1 1 12rem; }
  .grant-server { font-weight: 600; color: var(--text); font-family: ui-monospace, monospace; font-size: 0.82rem; }
  .grant-time { color: var(--muted); font-size: 0.78rem; }
  .grant-row form { margin: 0; flex-shrink: 0; }
  .grant-row button { width: auto; margin: 0; padding: 0.28rem 0.65rem; font-size: 0.78rem; white-space: nowrap; }
  .row { display: flex; gap: 0.5rem; align-items: center; justify-content: space-between; border-top: 1px solid var(--line); padding: 0.6rem 0; }
  .row span { font-size: 0.85rem; }
  .row form { margin: 0; flex-shrink: 0; }
  .row button { width: auto; margin: 0; padding: 0.35rem 0.8rem; font-size: 0.85rem; white-space: nowrap; }
  .ahead-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(10rem, 1fr)); gap: 0.6rem; }
  .ok { color: var(--text); }
  label { display: block; color: var(--muted); font-size: 0.75rem; margin: 0.75rem 0 0.3rem; }
</style>`;

export function durationLabel(duration: UnlockDuration): string {
  if (duration === 'once') return 'Only this call';
  if (duration < 60) return `${duration} minutes`;
  if (duration >= 1440 && duration % 1440 === 0) {
    const days = duration / 1440;
    return days === 1 ? '1 day' : `${days} days`;
  }
  return duration === 60 ? '1 hour' : `${duration / 60} hours`;
}

export function untilLabel(epochMs: number): string {
  return `${new Date(epochMs).toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

export function remainingLabel(expiresAt: number, now = Date.now()): string {
  const diffMs = Math.max(0, expiresAt - now);
  if (diffMs < 60_000) return '<1m';
  const totalMinutes = Math.floor(diffMs / 60_000);
  const days = Math.floor(totalMinutes / 1440);
  const hours = Math.floor((totalMinutes % 1440) / 60);
  const minutes = totalMinutes % 60;
  if (days > 0) return hours > 0 ? `${days}d ${hours}h` : `${days}d`;
  if (hours > 0) return minutes > 0 ? `${hours}h ${minutes}m` : `${hours}h`;
  return `${minutes}m`;
}

function shortRollingLabel(minutes: number): string {
  if (minutes >= 1440 && minutes % 1440 === 0) return `${minutes / 1440}d`;
  if (minutes >= 60 && minutes % 60 === 0) return `${minutes / 60}h`;
  return `${minutes}m`;
}

export function shortClientId(clientId: string): string {
  if (clientId.length <= 24) return clientId;
  return `${clientId.slice(0, 14)}…${clientId.slice(-6)}`;
}

export interface FactorFields {
  askForCode: boolean;
}

function factorInputs({ askForCode }: FactorFields): string {
  return [
    '  <input type="password" name="password" placeholder="Password" required autocomplete="current-password">',
    askForCode
      ? '  <input type="text" name="code" placeholder="Code from your authenticator app" required autocomplete="one-time-code" inputmode="numeric" pattern="[0-9 ]*" maxlength="12">'
      : ''
  ]
    .filter(Boolean)
    .join('\n');
}

function durationSelect(choices: readonly UnlockDuration[], selected: UnlockDuration | undefined, id = 'duration'): string {
  const options = choices.map(choice => `<option value="${choice}"${choice === selected ? ' selected' : ''}>${esc(durationLabel(choice))}</option>`).join('');
  return `<label for="${esc(id)}">Unlock for</label>\n  <select id="${esc(id)}" name="duration">${options}</select>`;
}

function page(title: string, body: string, wide = false): string {
  return renderPage(title, `${PAGE_STYLE}\n<div class="card${wide ? ' wide' : ''}">\n${body}\n</div>`);
}

function clientLabel(request: Pick<UnlockRequest, 'clientId' | 'clientName'>): string {
  return request.clientName ? `${request.clientName} (${request.clientId})` : request.clientId;
}

export interface RequestPageInput {
  request: UnlockRequest;
  lockDescription: string;
  choices: readonly UnlockDuration[];
  selected: UnlockDuration | undefined;
  csrf: string;
  factors: FactorFields;
  error?: string;
}

/** Shows the hub's own record; the model's arguments sit outside the form. */
export function renderRequestPage({ request, lockDescription, choices, selected, csrf, factors, error }: RequestPageInput): string {
  const call = request.tool
    ? `  <p class="label">Call that asked (${request.argsComplete === false ? 'cut at 2 KiB, written by the model' : 'written by the model'})</p>
  <code class="target">${esc(request.tool)}</code>
  <code class="target args">${esc(request.args ?? '{}')}</code>`
    : '  <p class="label">Asked ahead of a call</p>';
  return page(
    'Unlock a server — mcp-hub',
    `  <h1>Unlock "${esc(request.server)}"?</h1>
  <p>A client asks to use a locked server. Unlock it only if you started this.</p>
  <p class="label">Matching code — compare it with the one in your chat</p>
  <p class="code">${esc(request.code)}</p>
  <p class="label">Client</p>
  <code class="target">${esc(clientLabel(request))}</code>
  <p class="label">Locked on this server</p>
  <code class="target">${esc(lockDescription)}</code>
  <p class="label">Asked at</p>
  <code class="target">${esc(untilLabel(request.createdAt))} through ${esc(request.door)}</code>
${call}
  <form method="post">
  <input type="hidden" name="csrf" value="${esc(csrf)}">
  ${durationSelect(choices, selected)}
${factorInputs(factors)}
  ${error ? `<p class="error">${esc(error)}</p>` : ''}
  <button type="submit" name="action" value="unlock">Unlock</button>
  <button type="submit" name="action" value="deny" class="secondary" formnovalidate>Deny</button>
  </form>`
  );
}

export function renderOutcome(title: string, message: string, extra = ''): string {
  return page(`${title} — mcp-hub`, `  <h1>${esc(title)}</h1>\n  <p class="ok">${esc(message)}</p>\n${extra}`, extra.includes('client-group'));
}

export interface GrantListOptions {
  /** Optional resolver for the original client name (before alias override). */
  originalNames?: (clientId: string) => string | undefined;
  /** Reference epoch in ms for remaining time labels. Defaults to Date.now(). */
  now?: number;
}

export function renderGrantList(
  grants: readonly (UnlockGrant & { id: string })[],
  csrf: string,
  names: (clientId: string) => string | undefined,
  options: GrantListOptions = {}
): string {
  if (grants.length === 0) return '  <p class="label">Nothing is unlocked right now.</p>';
  const now = options.now ?? Date.now();
  const hiddenCsrf = `<input type="hidden" name="csrf" value="${esc(csrf)}">`;

  const grouped = new Map<string, (UnlockGrant & { id: string })[]>();
  for (const grant of grants) {
    const bucket = grouped.get(grant.clientId);
    if (bucket) {
      bucket.push(grant);
    } else {
      grouped.set(grant.clientId, [grant]);
    }
  }

  const groups = [...grouped.entries()].map(([clientId, items]) => {
    const displayName = names(clientId) ?? clientId;
    const originalName = options.originalNames?.(clientId);
    const metaParts: string[] = [];
    if (originalName && originalName !== displayName) metaParts.push(originalName);
    if (displayName !== clientId) metaParts.push(shortClientId(clientId));
    const sorted = [...items].toSorted((a, b) => a.server.localeCompare(b.server) || a.expiresAt - b.expiresAt);
    return { clientId, displayName, meta: metaParts.join(' · '), items: sorted };
  });

  groups.sort((a, b) => a.displayName.localeCompare(b.displayName) || a.clientId.localeCompare(b.clientId));

  const sections = groups
    .map(({ clientId, displayName, meta, items }) => {
      const bulkHref = `/manager/bulk-unlock?client=${encodeURIComponent(clientId)}`;
      const countLabel = `${items.length} ${items.length === 1 ? 'server' : 'servers'}`;
      const rows = items
        .map(grant => {
          const scope = grant.grantId === undefined ? 'every authorization' : 'one authorization';
          const what =
            grant.kind === 'once'
              ? `one call of ${grant.tool ?? '?'}`
              : grant.ttlMs
                ? `${remainingLabel(grant.expiresAt, now)} · rolling ${shortRollingLabel(Math.round(grant.ttlMs / 60_000))}`
                : `${remainingLabel(grant.expiresAt, now)} · until ${untilLabel(grant.expiresAt)}`;
          return `    <div class="grant-row">
      <div class="grant-info">
        <span class="grant-server">${esc(grant.server)}</span>
        <span class="badge">${esc(scope)}</span>
        <span class="grant-time">${esc(what)}</span>
      </div>
      <form method="post" action="/unlock/lock">${hiddenCsrf}<input type="hidden" name="grant" value="${esc(grant.id)}"><button type="submit">Lock now</button></form>
    </div>`;
        })
        .join('\n');

      return `  <section class="client-group" data-client="${esc(clientId)}">
    <div class="client-head">
      <div class="client-id-wrap">
        <span class="client-name">${esc(displayName)}</span>
        ${meta ? `<span class="client-meta">${esc(meta)}</span>` : ''}
      </div>
      <div class="client-actions">
        <span class="badge accent">${esc(countLabel)}</span>
        <a class="btn-sm link" href="${esc(bulkHref)}">Bulk unlock</a>
        <form method="post" action="/unlock/lock-client">${hiddenCsrf}<input type="hidden" name="client" value="${esc(clientId)}"><button type="submit" class="btn-sm danger">Lock all</button></form>
      </div>
    </div>
${rows}
  </section>`;
    })
    .join('\n');

  return `  <p class="section-title">Unlocked now (${grants.length})</p>\n${sections}`;
}

export function renderSignIn(factors: FactorFields, error?: string): string {
  return page(
    'Unlocks — mcp-hub',
    `  <h1>mcp-hub unlocks</h1>
  <p>Sign in to see open requests and what is unlocked.</p>
  <form method="post" action="/unlock">
${factorInputs(factors)}
  ${error ? `<p class="error">${esc(error)}</p>` : ''}
  <button type="submit">Sign in</button>
  </form>`
  );
}

export interface DashboardInput {
  csrf: string;
  pending: readonly { request: UnlockRequest; choices: readonly UnlockDuration[]; selected: UnlockDuration | undefined }[];
  grants: readonly (UnlockGrant & { id: string })[];
  names: (clientId: string) => string | undefined;
  originalNames?: (clientId: string) => string | undefined;
  lockable: readonly { server: string; choices: readonly UnlockDuration[] }[];
  clients: readonly { clientId: string; name?: string }[];
  notice?: string;
  now?: number;
}

export function renderDashboard({ csrf, pending, grants, names, originalNames, lockable, clients, notice, now }: DashboardInput): string {
  const hidden = `<input type="hidden" name="csrf" value="${esc(csrf)}">`;
  const requests = pending.length
    ? pending
        .map(
          ({ request, choices, selected }, idx) => `  <div class="pending-card">
    <div class="pending-head">
      <span><strong>${esc(request.code)}</strong> · <span class="grant-server">${esc(request.server)}</span> · ${esc(clientLabel(request))}${request.tool ? ` · ${esc(request.tool)}` : ''}</span>
    </div>
    ${request.tool ? `<code class="target args">${esc(request.args ?? '{}')}</code>` : ''}
    <form method="post" action="/unlock/decide">${hidden}<input type="hidden" name="request" value="${esc(request.id)}">
    ${durationSelect(choices, selected, `duration-req-${idx}`)}
    <div class="pending-actions">
      <button type="submit" name="action" value="unlock">Unlock</button>
      <button type="submit" name="action" value="deny" class="secondary">Deny</button>
    </div></form>
  </div>`
        )
        .join('\n')
    : '  <p class="label">No open requests.</p>';
  const servers = lockable.map(entry => `<option value="${esc(entry.server)}">${esc(entry.server)}</option>`).join('');
  const choices = [...new Set(lockable.flatMap(entry => entry.choices.filter(choice => choice !== 'once')))].toSorted((a, b) => Number(a) - Number(b));
  const clientOptions = clients.map(client => `<option value="${esc(client.clientId)}">${esc(client.name ? `${client.name} (${client.clientId})` : client.clientId)}</option>`).join('');
  const ahead =
    lockable.length && clients.length
      ? `  <p class="section-title">Unlock ahead of a call</p>
  <p class="label">Applies to every authorization of the selected client.</p>
  <form method="post" action="/unlock/grant">${hidden}
  <div class="ahead-grid">
    <div><label for="server">Server</label><select id="server" name="server">${servers}</select></div>
    <div><label for="client">Client</label><select id="client" name="client">${clientOptions}</select></div>
  </div>
  ${durationSelect(choices, choices.includes(30) ? 30 : choices[0], 'duration-ahead')}
  <button type="submit">Unlock</button></form>`
      : '';
  return page(
    'Unlocks — mcp-hub',
    `  <div class="dash-head">
    <h1>mcp-hub unlocks</h1>
    <div class="dash-nav">
      <a href="/manager/bulk-unlock">Bulk unlock</a>
      <a href="/manager">Manager ↗</a>
    </div>
  </div>
  ${notice ? `<p class="ok">${esc(notice)}</p>` : '<p>Signed in for 30 minutes (shared session with Manager).</p>'}
  <p class="section-title">Open requests${pending.length ? ` (${pending.length})` : ''}</p>
${requests}
${renderGrantList(grants, csrf, names, { ...(originalNames ? { originalNames } : {}), ...(now !== undefined ? { now } : {}) })}
${ahead}`,
    true
  );
}
