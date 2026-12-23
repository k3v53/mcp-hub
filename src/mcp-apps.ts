import type { McpServer, CallToolResult } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { formatBytes, type ArtifactStore } from './artifacts.js';
import { VERSION } from './version.js';

export const IMAGE_VIEWER_URI = 'ui://mcp-hub/image-viewer-v1';
export const MCP_APP_MIME_TYPE = 'text/html;profile=mcp-app';
export const VIEWABLE_IMAGE_MIMES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp']);

const ARTIFACT_PATH_PATTERN = /^\/artifacts\/([a-f0-9-]{36})$/;

export interface VerifiedArtifactImage {
  id: string;
  url: string;
  mimeType: string;
  filename: string;
  size: number;
  expiresAt: number;
}

export type ArtifactValidationResult =
  | { ok: true; artifact: VerifiedArtifactImage }
  | { ok: false; reason: string };

/**
 * Validates that `rawUrl` is a genuine, unexpired, HMAC-signed image artifact
 * issued by this hub's `ArtifactStore`. Rebuilds a canonical URL from the
 * verified components so arbitrary query parameters or foreign origins can
 * never pass through to the MCP App iframe.
 */
export function parseAndVerifyArtifactUrl(rawUrl: string, store: ArtifactStore): ArtifactValidationResult {
  let parsed: URL;
  let expectedOrigin: string;
  try {
    parsed = new URL(rawUrl.trim());
    expectedOrigin = new URL(store.externalUrl).origin;
  } catch {
    return { ok: false, reason: 'Invalid artifact URL.' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, reason: 'Only http(s) artifact URLs issued by this hub are allowed.' };
  }
  if (parsed.origin !== expectedOrigin) {
    return { ok: false, reason: 'Only artifacts served by this hub origin are allowed.' };
  }

  const match = ARTIFACT_PATH_PATTERN.exec(parsed.pathname);
  if (!match) {
    return { ok: false, reason: 'URL path is not a valid hub artifact path.' };
  }
  const id = match[1];
  const exp = parsed.searchParams.get('exp');
  const sig = parsed.searchParams.get('sig');
  if (!store.verify(id, exp, sig)) {
    return { ok: false, reason: 'Artifact signature is invalid or the link has expired.' };
  }

  const meta = store.inspect(id);
  if (!meta) {
    return { ok: false, reason: 'Artifact was not found or has expired.' };
  }
  if (!VIEWABLE_IMAGE_MIMES.has(meta.mimeType)) {
    return { ok: false, reason: `Unsupported MIME type "${meta.mimeType}". Only PNG, JPEG, GIF, and WebP images can be rendered.` };
  }

  const canonicalUrl = `${store.externalUrl}/artifacts/${id}?exp=${encodeURIComponent(exp!)}&sig=${encodeURIComponent(sig!)}`;
  return {
    ok: true,
    artifact: {
      id: meta.id,
      url: canonicalUrl,
      mimeType: meta.mimeType,
      filename: meta.filename,
      size: meta.size,
      expiresAt: meta.expiresAt
    }
  };
}

/**
 * Self-contained HTML5 viewer conforming to the MCP Apps specification
 * (SEP-1865 / io.modelcontextprotocol/ui). Communicates with the host over
 * JSON-RPC 2.0 `postMessage` and also checks `window.openai.toolOutput` as a
 * compatibility fallback for ChatGPT Apps SDK hosts.
 */
export function buildImageViewerHtml(allowedOrigin: string): string {
  const safeOriginJson = JSON.stringify(allowedOrigin);
  const safeVersionJson = JSON.stringify(VERSION);

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MCP Hub Image Viewer</title>
<style>
  :root {
    color-scheme: light dark;
    --bg: #ffffff;
    --surface: #f5f7fa;
    --border: #dfe3e8;
    --text: #1a1f24;
    --muted: #5f6b7a;
    --accent: #2563eb;
    --error: #b91c1c;
    --error-bg: #fef2f2;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #121417;
      --surface: #1b1f24;
      --border: #2c333b;
      --text: #e6edf3;
      --muted: #9aa5b1;
      --accent: #60a5fa;
      --error: #fca5a5;
      --error-bg: #2a1515;
    }
  }
  :root[data-theme="dark"] {
    --bg: #121417;
    --surface: #1b1f24;
    --border: #2c333b;
    --text: #e6edf3;
    --muted: #9aa5b1;
    --accent: #60a5fa;
    --error: #fca5a5;
    --error-bg: #2a1515;
  }
  :root[data-theme="light"] {
    --bg: #ffffff;
    --surface: #f5f7fa;
    --border: #dfe3e8;
    --text: #1a1f24;
    --muted: #5f6b7a;
    --accent: #2563eb;
    --error: #b91c1c;
    --error-bg: #fef2f2;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 12px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
  }
  .card {
    border: 1px solid var(--border);
    border-radius: 12px;
    overflow: hidden;
    background: var(--surface);
  }
  .header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    font-size: 13px;
  }
  .title {
    font-weight: 600;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .open-btn {
    flex-shrink: 0;
    color: var(--accent);
    text-decoration: none;
    font-weight: 500;
    font-size: 12px;
    background: transparent;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 4px 10px;
    cursor: pointer;
  }
  .open-btn:hover { background: var(--bg); }
  .stage {
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 120px;
    background: var(--bg);
  }
  .stage img {
    display: block;
    max-width: 100%;
    height: auto;
    max-height: 75vh;
  }
  .status {
    padding: 20px 16px;
    font-size: 13px;
    color: var(--muted);
    text-align: center;
  }
  .status.error {
    color: var(--error);
    background: var(--error-bg);
  }
  .footer {
    padding: 8px 14px;
    border-top: 1px solid var(--border);
    font-size: 12px;
    color: var(--muted);
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }
  [hidden] { display: none !important; }
</style>
</head>
<body>
  <div class="card">
    <div class="header" id="header" hidden>
      <div class="title" id="title"></div>
      <a class="open-btn" id="openLink" target="_blank" rel="noopener noreferrer">Open original</a>
    </div>
    <div class="stage" id="stage">
      <div class="status" id="status">Waiting for image…</div>
      <img id="img" alt="" hidden>
    </div>
    <div class="footer" id="footer" hidden>
      <span id="meta"></span>
    </div>
  </div>
<script>
(() => {
  const ALLOWED_ORIGIN = ${safeOriginJson};
  const APP_VERSION = ${safeVersionJson};
  let nextId = 1;
  const initId = nextId++;

  const elHeader = document.getElementById('header');
  const elTitle = document.getElementById('title');
  const elOpen = document.getElementById('openLink');
  const elStatus = document.getElementById('status');
  const elImg = document.getElementById('img');
  const elFooter = document.getElementById('footer');
  const elMeta = document.getElementById('meta');

  let currentUrl = '';

  function formatBytes(bytes) {
    if (typeof bytes !== 'number' || !Number.isFinite(bytes)) return '';
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
  }

  function postRpc(payload) {
    try {
      window.parent.postMessage(payload, '*');
    } catch {
      // Standalone preview without parent frame.
    }
  }

  function notifySize() {
    const width = Math.ceil(document.documentElement.scrollWidth);
    const height = Math.ceil(document.documentElement.scrollHeight);
    postRpc({
      jsonrpc: '2.0',
      method: 'ui/notifications/size-changed',
      params: { width, height }
    });
  }

  function showError(msg) {
    elImg.hidden = true;
    elImg.removeAttribute('src');
    elStatus.hidden = false;
    elStatus.className = 'status error';
    elStatus.textContent = msg;
    notifySize();
  }

  function applyTheme(ctx) {
    if (ctx && (ctx.theme === 'dark' || ctx.theme === 'light')) {
      document.documentElement.setAttribute('data-theme', ctx.theme);
    }
  }

  function isAllowedImageUrl(urlStr) {
    try {
      const u = new URL(urlStr);
      return u.origin === ALLOWED_ORIGIN && /^\\/artifacts\\/[a-f0-9-]{36}$/.test(u.pathname);
    } catch {
      return false;
    }
  }

  function renderData(data) {
    if (!data || typeof data !== 'object') return;
    if (!data.url || typeof data.url !== 'string' || !isAllowedImageUrl(data.url)) {
      showError('Invalid or disallowed image URL.');
      return;
    }

    currentUrl = data.url;
    const titleText = typeof data.title === 'string' && data.title.trim()
      ? data.title.trim()
      : (typeof data.filename === 'string' ? data.filename : 'Artifact image');

    elTitle.textContent = titleText;
    elOpen.href = currentUrl;
    elHeader.hidden = false;

    const parts = [];
    if (typeof data.mimeType === 'string') parts.push(data.mimeType.toUpperCase().replace('IMAGE/', ''));
    const sz = formatBytes(data.size);
    if (sz) parts.push(sz);
    elMeta.textContent = parts.join(' · ');
    elFooter.hidden = parts.length === 0;

    elStatus.hidden = false;
    elStatus.className = 'status';
    elStatus.textContent = 'Loading image…';
    elImg.hidden = true;
    elImg.alt = titleText;
    elImg.onload = () => {
      elStatus.hidden = true;
      elImg.hidden = false;
      const dim = elImg.naturalWidth && elImg.naturalHeight
        ? elImg.naturalWidth + ' × ' + elImg.naturalHeight
        : '';
      const updated = [dim, ...parts].filter(Boolean);
      elMeta.textContent = updated.join(' · ');
      elFooter.hidden = updated.length === 0;
      notifySize();
    };
    elImg.onerror = () => {
      showError('Image could not be loaded (it may have expired).');
    };
    elImg.src = currentUrl;
  }

  elOpen.addEventListener('click', (ev) => {
    if (!currentUrl) return;
    if (window.parent && window.parent !== window) {
      ev.preventDefault();
      postRpc({
        jsonrpc: '2.0',
        id: nextId++,
        method: 'ui/open-link',
        params: { url: currentUrl }
      });
    }
  });

  window.addEventListener('message', (event) => {
    if (event.source !== window.parent) return;
    let msg = event.data;
    if (typeof msg === 'string') {
      try { msg = JSON.parse(msg); } catch { return; }
    }
    if (!msg || typeof msg !== 'object') return;

    if (msg.id === initId && msg.result) {
      applyTheme(msg.result.hostContext);
      postRpc({ jsonrpc: '2.0', method: 'ui/notifications/initialized' });
      return;
    }

    if (msg.method === 'ui/notifications/host-context-changed') {
      applyTheme(msg.params);
      return;
    }

    if (msg.method === 'ui/notifications/tool-result' && msg.params) {
      if (msg.params.isError) {
        const txt = Array.isArray(msg.params.content)
          ? msg.params.content.map(c => (c && typeof c.text === 'string' ? c.text : '')).filter(Boolean).join(' ')
          : '';
        showError(txt || 'Unable to render artifact.');
        return;
      }
      if (msg.params.structuredContent) {
        renderData(msg.params.structuredContent);
        return;
      }
      if (Array.isArray(msg.params.content)) {
        const txt = msg.params.content.map(c => (c && typeof c.text === 'string' ? c.text : '')).filter(Boolean).join('\\n');
        const escapedOrigin = ALLOWED_ORIGIN.replace(/[.*+?^\${}()|[\\]\\\\]/g, '\\\\$&');
        const urlMatch = new RegExp(escapedOrigin + '\\\\/artifacts\\\\/[a-f0-9-]{36}\\\\?[^\\\\s)"<>]+').exec(txt);
        if (urlMatch) {
          renderData({ url: urlMatch[0] });
          return;
        }
      }
    }
  });

  // Compatibility fallback for hosts exposing window.openai.toolOutput directly.
  if (window.openai && window.openai.toolOutput) {
    renderData(window.openai.toolOutput);
  }

  postRpc({
    jsonrpc: '2.0',
    id: initId,
    method: 'ui/initialize',
    params: {
      appInfo: { name: 'mcp-hub-image-viewer', version: APP_VERSION },
      appCapabilities: {},
      protocolVersion: '2026-01-26'
    }
  });
})();
</script>
</body>
</html>`;
}

const renderArtifactOutput = z.object({
  id: z.string(),
  url: z.string(),
  mimeType: z.string(),
  filename: z.string(),
  size: z.number().int(),
  expiresAt: z.number().int(),
  title: z.string().optional()
});

function toolError(message: string): CallToolResult {
  return { content: [{ type: 'text', text: message }], isError: true };
}

/**
 * Registers the MCP Apps image viewer resource and the `render_artifact`
 * presentation tool on the `/hub` MCP server.
 */
export function registerImageViewerApp(hub: McpServer, artifacts: ArtifactStore): void {
  const allowedOrigin = new URL(artifacts.externalUrl).origin;
  const html = buildImageViewerHtml(allowedOrigin);

  hub.registerResource(
    'image-viewer',
    IMAGE_VIEWER_URI,
    {
      title: 'MCP Hub Image Viewer',
      description: 'Sandboxed MCP Apps viewer for signed image artifacts issued by this hub.',
      mimeType: MCP_APP_MIME_TYPE
    },
    async uri => {
      console.log(`mcp-hub: served MCP App resource ${uri.href}`);
      return {
        contents: [
          {
            uri: uri.href,
            mimeType: MCP_APP_MIME_TYPE,
            text: html,
            _meta: {
              ui: {
                csp: {
                  resourceDomains: [allowedOrigin],
                  connectDomains: []
                },
                prefersBorder: true
              }
            }
          }
        ]
      };
    }
  );

  hub.registerTool(
    'render_artifact',
    {
      title: 'Render an artifact image',
      description:
        'Render a signed PNG, JPEG, GIF, or WebP image artifact previously issued by this hub inline via MCP Apps. ' +
        'Only accepts verified URLs from this hub\'s /artifacts/ endpoint; returns a plain-text link fallback for clients without MCP Apps.',
      inputSchema: z.object({
        url: z.string().describe('Signed artifact URL previously returned by this hub (/artifacts/...).'),
        title: z.string().max(120).optional().describe('Optional caption or title to show above the image.')
      }),
      outputSchema: renderArtifactOutput,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      _meta: {
        ui: {
          resourceUri: IMAGE_VIEWER_URI
        }
      }
    },
    async ({ url, title }) => {
      const checked = parseAndVerifyArtifactUrl(url, artifacts);
      if (!checked.ok) return toolError(checked.reason);
      const { artifact } = checked;
      console.log(`mcp-hub: render_artifact invoked (${artifact.mimeType}, ${artifact.size} bytes)`);
      const cleanTitle = title?.trim() || undefined;
      const label = cleanTitle ?? artifact.filename;
      const fallbackText = `${label} (${artifact.mimeType}, ${formatBytes(artifact.size)}): ${artifact.url}`;
      const structuredContent = {
        ...artifact,
        ...(cleanTitle ? { title: cleanTitle } : {})
      };
      return {
        content: [{ type: 'text', text: fallbackText }],
        structuredContent
      };
    }
  );
}
