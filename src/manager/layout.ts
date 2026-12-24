import { escapeHtml } from '../auth/page.js';

export type ManagerTab = 'overview' | 'upstreams' | 'clients' | 'tokens' | 'bulk-unlock';

export type ManagerBadgeTone = 'ok' | 'warn' | 'danger' | 'muted' | 'accent';

export interface ManagerBanner {
  tone: 'ok' | 'warn' | 'error' | 'info';
  message: string;
}

export interface ManagerLayoutOptions {
  title: string;
  activeTab: ManagerTab;
  csrf: string;
  content: string;
  banner?: ManagerBanner;
  subtitle?: string;
}

export interface ManagerLoginPageOptions {
  next: string;
  askForCode: boolean;
  error?: string;
  disabled?: boolean;
}

const NAV_ITEMS: ReadonlyArray<{ id: ManagerTab; label: string; href: string }> = [
  { id: 'overview', label: 'Resumen', href: '/manager' },
  { id: 'upstreams', label: 'Servidores & Upstreams', href: '/manager/upstreams' },
  { id: 'clients', label: 'Clientes', href: '/manager/clients' },
  { id: 'tokens', label: 'API Tokens', href: '/manager/tokens' },
  { id: 'bulk-unlock', label: 'Unlocks en masa', href: '/manager/bulk-unlock' }
];

const SHARED_STYLE = `
  :root {
    color-scheme: light dark;
    --bg: #111826;
    --card: #1f2937;
    --surface: #172030;
    --text: #e5e7eb;
    --muted: #9ca3af;
    --line: #374151;
    --field: #111826;
    --accent: #6366f1;
    --accent-hover: #4f46e5;
    --ok: #34d399;
    --ok-bg: rgb(52 211 153 / 14%);
    --warn: #fbbf24;
    --warn-bg: rgb(251 191 36 / 14%);
    --error: #f87171;
    --error-bg: rgb(248 113 113 / 14%);
    --info: #818cf8;
    --info-bg: rgb(99 102 241 / 14%);
    --shadow: rgb(0 0 0 / 40%);
  }
  @media (prefers-color-scheme: light) {
    :root {
      --bg: #f3f4f6;
      --card: #ffffff;
      --surface: #f9fafb;
      --text: #111827;
      --muted: #4b5563;
      --line: #d1d5db;
      --field: #f9fafb;
      --ok: #047857;
      --ok-bg: rgb(16 185 129 / 12%);
      --warn: #b45309;
      --warn-bg: rgb(245 158 11 / 14%);
      --error: #b91c1c;
      --error-bg: rgb(239 68 68 / 12%);
      --info: #4338ca;
      --info-bg: rgb(99 102 241 / 12%);
      --shadow: rgb(15 23 42 / 10%);
    }
  }
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); margin: 0; min-height: 100vh; }
  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }
  .shell { max-width: 1120px; margin: 0 auto; padding: 1.25rem 1rem 2.5rem; }
  .topbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.75rem; margin-bottom: 1rem; }
  .brand { display: flex; flex-direction: column; gap: 0.15rem; }
  .brand h1 { font-size: 1.2rem; margin: 0; }
  .brand span { font-size: 0.82rem; color: var(--muted); }
  .topbar-actions { display: flex; align-items: center; gap: 0.5rem; }
  .topbar-actions form { margin: 0; }
  .nav { display: flex; flex-wrap: wrap; gap: 0.4rem; padding: 0.35rem; background: var(--card); border: 1px solid var(--line); border-radius: 12px; margin-bottom: 1.25rem; box-shadow: 0 4px 16px var(--shadow); }
  .nav a { padding: 0.45rem 0.8rem; border-radius: 8px; font-size: 0.88rem; color: var(--muted); font-weight: 500; }
  .nav a:hover { background: var(--surface); color: var(--text); text-decoration: none; }
  .nav a.active { background: var(--accent); color: #fff; }
  .nav a.external { margin-left: auto; border: 1px solid var(--line); color: var(--text); }
  .banner { padding: 0.75rem 1rem; border-radius: 10px; margin-bottom: 1rem; font-size: 0.9rem; border: 1px solid transparent; }
  .banner-ok { background: var(--ok-bg); color: var(--ok); border-color: var(--ok); }
  .banner-warn { background: var(--warn-bg); color: var(--warn); border-color: var(--warn); }
  .banner-error { background: var(--error-bg); color: var(--error); border-color: var(--error); }
  .banner-info { background: var(--info-bg); color: var(--info); border-color: var(--info); }
  .card { background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 1.15rem 1.25rem; box-shadow: 0 6px 22px var(--shadow); }
  .card h2 { font-size: 1rem; margin: 0 0 0.4rem; }
  .card p { font-size: 0.88rem; color: var(--muted); margin: 0 0 0.85rem; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 0.9rem; margin-bottom: 1.1rem; }
  .stat { font-size: 1.75rem; font-weight: 700; margin: 0.25rem 0; }
  .stat-sub { font-size: 0.8rem; color: var(--muted); }
  .badge { display: inline-flex; align-items: center; gap: 0.25rem; padding: 0.15rem 0.55rem; border-radius: 999px; font-size: 0.76rem; font-weight: 600; white-space: nowrap; }
  .badge-ok { background: var(--ok-bg); color: var(--ok); }
  .badge-warn { background: var(--warn-bg); color: var(--warn); }
  .badge-danger { background: var(--error-bg); color: var(--error); }
  .badge-accent { background: var(--info-bg); color: var(--info); }
  .badge-muted { background: var(--surface); color: var(--muted); border: 1px solid var(--line); }
  .btn { display: inline-flex; align-items: center; justify-content: center; gap: 0.35rem; padding: 0.48rem 0.9rem; border-radius: 8px; border: 0; background: var(--accent); color: #fff; font-size: 0.88rem; font-weight: 500; cursor: pointer; }
  .btn:hover { background: var(--accent-hover); text-decoration: none; }
  .btn-secondary { background: transparent; color: var(--text); border: 1px solid var(--line); }
  .btn-secondary:hover { background: var(--surface); }
  .btn-danger { background: transparent; color: var(--error); border: 1px solid var(--error); }
  .btn-danger:hover { background: var(--error-bg); }
  .btn-block { width: 100%; margin-top: 0.9rem; padding: 0.62rem 1rem; font-size: 0.95rem; }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
  th, td { text-align: left; padding: 0.6rem 0.7rem; border-bottom: 1px solid var(--line); vertical-align: middle; }
  th { font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
  .login-wrap { display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 1rem; }
  .login-card { width: min(23rem, 94vw); background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 2rem; box-shadow: 0 8px 30px var(--shadow); }
  .login-card h1 { font-size: 1.15rem; margin: 0 0 0.25rem; }
  .login-card p { font-size: 0.86rem; color: var(--muted); margin: 0 0 1.2rem; }
  label.field-label { display: block; font-size: 0.78rem; color: var(--muted); margin: 0.7rem 0 0.3rem; }
  input[type=password], input[type=text], select { width: 100%; padding: 0.6rem; border-radius: 8px; border: 1px solid var(--line); background: var(--field); color: inherit; font-size: 0.95rem; }
  .error-text { color: var(--error); font-size: 0.86rem; margin: 0.75rem 0 0; }
  .muted { color: var(--muted); }
  .row-actions { display: flex; flex-wrap: wrap; gap: 0.45rem; align-items: center; }
  .mt-1 { margin-top: 0.75rem; }
  @media (max-width: 640px) {
    .nav a.external { margin-left: 0; }
    .topbar { align-items: flex-start; }
  }
`;

export function renderBadge(label: string, tone: ManagerBadgeTone = 'muted'): string {
  return `<span class="badge badge-${tone}">${escapeHtml(label)}</span>`;
}

export function renderBanner(banner: ManagerBanner): string {
  return `<div class="banner banner-${banner.tone}" role="status">${escapeHtml(banner.message)}</div>`;
}

function documentShell(title: string, body: string): string {
  return `<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>${escapeHtml(title)}</title>
<style>${SHARED_STYLE}</style>
</head>
<body>
${body}
</body>
</html>`;
}

export function renderManagerPage(options: ManagerLayoutOptions): string {
  const navLinks = NAV_ITEMS.map(
    item => `<a href="${item.href}"${item.id === options.activeTab ? ' class="active" aria-current="page"' : ''}>${escapeHtml(item.label)}</a>`
  ).join('\n    ');
  const subtitle = options.subtitle ? `<span>${escapeHtml(options.subtitle)}</span>` : '<span>Administración de servidores, clientes OAuth y unlocks</span>';
  const banner = options.banner ? renderBanner(options.banner) : '';

  return documentShell(
    `${options.title} — MCP Hub Manager`,
    `<div class="shell">
  <header class="topbar">
    <div class="brand">
      <h1>MCP Hub Manager</h1>
      ${subtitle}
    </div>
    <div class="topbar-actions">
      <a class="btn btn-secondary" href="/unlock">Ir a /unlock</a>
      <form method="post" action="/manager/logout">
        <input type="hidden" name="csrf" value="${escapeHtml(options.csrf)}">
        <button class="btn btn-danger" type="submit">Cerrar sesión</button>
      </form>
    </div>
  </header>
  <nav class="nav" aria-label="Navegación principal">
    ${navLinks}
    <a class="external" href="/unlock">/unlock ↗</a>
  </nav>
  ${banner}
  <main>
    ${options.content}
  </main>
</div>`
  );
}

export function renderManagerLoginPage(options: ManagerLoginPageOptions): string {
  const codeField = options.askForCode
    ? `<label class="field-label" for="code">Código TOTP</label>
      <input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" placeholder="123456"${options.disabled ? ' disabled' : ' required'}>`
    : '';
  const errorBlock = options.error ? `<p class="error-text" role="alert">${escapeHtml(options.error)}</p>` : '';

  return documentShell(
    'Iniciar sesión — MCP Hub Manager',
    `<div class="login-wrap">
  <form class="login-card" method="post" action="/manager/login">
    <h1>MCP Hub Manager</h1>
    <p>Iniciá sesión como operador para administrar servidores, upstreams OAuth, clientes y unlocks.</p>
    <input type="hidden" name="next" value="${escapeHtml(options.next)}">
    <label class="field-label" for="password">Contraseña</label>
    <input id="password" name="password" type="password" autocomplete="current-password" autofocus${options.disabled ? ' disabled' : ' required'}>
    ${codeField}
    <button class="btn btn-block" type="submit"${options.disabled ? ' disabled' : ''}>Ingresar</button>
    ${errorBlock}
  </form>
</div>`
  );
}

export function renderManagerMessagePage(title: string, message: string, backHref = '/manager', backLabel = 'Volver al panel'): string {
  return documentShell(
    `${title} — MCP Hub Manager`,
    `<div class="login-wrap">
  <div class="login-card">
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(message)}</p>
    <a class="btn btn-block" href="${escapeHtml(backHref)}">${escapeHtml(backLabel)}</a>
  </div>
</div>`
  );
}
