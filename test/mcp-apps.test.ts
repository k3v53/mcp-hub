import { describe, expect, it } from 'vitest';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { ArtifactStore } from '../src/artifacts.js';
import { buildHubServer } from '../src/hub.js';
import { IMAGE_VIEWER_URI, MCP_APP_MIME_TYPE, buildImageViewerHtml, parseAndVerifyArtifactUrl } from '../src/mcp-apps.js';
import type { Supervisor } from '../src/supervisor.js';

const ONE_PIXEL_PNG = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=',
  'base64'
);
const FAKE_JPEG_HEADER = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(64 * 1024, 0xaa), Buffer.from([0xff, 0xd9])]);

function makeSupervisor(): Supervisor {
  return {
    servers: new Map(),
    get: () => undefined
  } as unknown as Supervisor;
}

async function connectHub(artifacts?: ArtifactStore) {
  const mcp = buildHubServer(makeSupervisor(), 'test-secret', 'modern', undefined, artifacts);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'test-client', version: '1.0.0' });
  await Promise.all([mcp.connect(serverTransport), client.connect(clientTransport)]);
  return {
    client,
    close: async () => {
      await Promise.all([client.close(), mcp.close()]);
    }
  };
}

describe('parseAndVerifyArtifactUrl', () => {
  it('accepts a valid 1px PNG artifact and returns canonical metadata', () => {
    const store = new ArtifactStore({ externalUrl: 'https://mcp.example.com', secret: 's3cr3t' });
    const stored = store.put({ data: ONE_PIXEL_PNG, mimeType: 'image/png', filename: 'pixel.png' });
    const res = parseAndVerifyArtifactUrl(stored.url, store);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.artifact.id).toBe(stored.id);
      expect(res.artifact.url).toBe(stored.url);
      expect(res.artifact.mimeType).toBe('image/png');
      expect(res.artifact.filename).toBe('pixel.png');
      expect(res.artifact.size).toBe(ONE_PIXEL_PNG.byteLength);
    }
  });

  it('strips arbitrary extra query parameters into a canonical URL', () => {
    const store = new ArtifactStore({ externalUrl: 'https://mcp.example.com', secret: 's3cr3t' });
    const stored = store.put({ data: ONE_PIXEL_PNG, mimeType: 'image/png' });
    const res = parseAndVerifyArtifactUrl(`${stored.url}&extra=evil&redirect=https://attacker.example`, store);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.artifact.url).toBe(stored.url);
    }
  });

  it('accepts a larger JPEG screenshot artifact', () => {
    const store = new ArtifactStore({ externalUrl: 'https://mcp.example.com', secret: 's3cr3t' });
    const stored = store.put({ data: FAKE_JPEG_HEADER, mimeType: 'image/jpeg', filename: 'desktop.jpg' });
    const res = parseAndVerifyArtifactUrl(stored.url, store);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.artifact.mimeType).toBe('image/jpeg');
      expect(res.artifact.size).toBe(FAKE_JPEG_HEADER.byteLength);
    }
  });

  it('rejects foreign origins and SSRF-like URLs', () => {
    const store = new ArtifactStore({ externalUrl: 'https://mcp.example.com', secret: 's3cr3t' });
    const stored = store.put({ data: ONE_PIXEL_PNG, mimeType: 'image/png' });
    const evilOrigin = stored.url.replace('https://mcp.example.com', 'https://evil.example');
    expect(parseAndVerifyArtifactUrl(evilOrigin, store).ok).toBe(false);
    expect(parseAndVerifyArtifactUrl('http://127.0.0.1:8080/artifacts/' + stored.id, store).ok).toBe(false);
    expect(parseAndVerifyArtifactUrl('javascript:alert(1)', store).ok).toBe(false);
  });

  it('rejects invalid signatures', () => {
    const store = new ArtifactStore({ externalUrl: 'https://mcp.example.com', secret: 's3cr3t' });
    const stored = store.put({ data: ONE_PIXEL_PNG, mimeType: 'image/png' });
    const tampered = stored.url.replace(/sig=[^&]+/, 'sig=invalid');
    const res = parseAndVerifyArtifactUrl(tampered, store);
    expect(res.ok).toBe(false);
  });

  it('rejects expired artifacts', () => {
    let now = 1_700_000_000_000;
    const store = new ArtifactStore({ externalUrl: 'https://mcp.example.com', secret: 's3cr3t', ttlMs: 1000, now: () => now });
    const stored = store.put({ data: ONE_PIXEL_PNG, mimeType: 'image/png' });
    now += 2000;
    const res = parseAndVerifyArtifactUrl(stored.url, store);
    expect(res.ok).toBe(false);
  });

  it('rejects disallowed MIME types such as SVG, HTML, and PDF', () => {
    const store = new ArtifactStore({ externalUrl: 'https://mcp.example.com', secret: 's3cr3t' });
    for (const mimeType of ['image/svg+xml', 'text/html', 'application/pdf', 'application/octet-stream']) {
      const stored = store.put({ data: Buffer.from('not-a-raster-image'), mimeType });
      const res = parseAndVerifyArtifactUrl(stored.url, store);
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.reason).toContain('Unsupported MIME type');
    }
  });
});

describe('MCP Apps image viewer on /hub', () => {
  it('exposes render_artifact with _meta.ui.resourceUri and the ui:// resource with CSP', async () => {
    const store = new ArtifactStore({ externalUrl: 'https://mcp.kevin.net.ar', secret: 's3cr3t' });
    const { client, close } = await connectHub(store);
    try {
      const { tools } = await client.listTools();
      const renderTool = tools.find(t => t.name === 'render_artifact');
      expect(renderTool).toBeDefined();
      expect(renderTool?._meta).toEqual({ ui: { resourceUri: IMAGE_VIEWER_URI } });

      const { resources } = await client.listResources();
      const viewerRes = resources.find(r => r.uri === IMAGE_VIEWER_URI);
      expect(viewerRes).toBeDefined();
      expect(viewerRes?.mimeType).toBe(MCP_APP_MIME_TYPE);

      const read = await client.readResource({ uri: IMAGE_VIEWER_URI });
      expect(read.contents).toHaveLength(1);
      const item = read.contents[0] as { uri: string; mimeType?: string; text?: string; _meta?: { ui?: { csp?: { resourceDomains?: string[] } } } };
      expect(item.mimeType).toBe(MCP_APP_MIME_TYPE);
      expect(item._meta?.ui?.csp?.resourceDomains).toEqual(['https://mcp.kevin.net.ar']);
      expect(item.text).toContain('ui/initialize');
      expect(item.text).toContain('ui/notifications/initialized');
      expect(item.text).toContain('ui/notifications/tool-result');
      expect(item.text).toContain('https://mcp.kevin.net.ar');
    } finally {
      await close();
    }
  });

  it('returns structuredContent and plain-text fallback for non-MCP-Apps clients', async () => {
    const store = new ArtifactStore({ externalUrl: 'https://mcp.kevin.net.ar', secret: 's3cr3t' });
    const stored = store.put({ data: ONE_PIXEL_PNG, mimeType: 'image/png', filename: 'opcenter.png' });
    const { client, close } = await connectHub(store);
    try {
      const result = await client.callTool({
        name: 'render_artifact',
        arguments: { url: stored.url, title: 'AI Operations Center' }
      });
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent).toEqual({
        id: stored.id,
        url: stored.url,
        mimeType: 'image/png',
        filename: 'opcenter.png',
        size: ONE_PIXEL_PNG.byteLength,
        expiresAt: stored.expiresAt,
        title: 'AI Operations Center'
      });
      const textBlock = (result.content as Array<{ type: string; text?: string }>).find(c => c.type === 'text');
      expect(textBlock?.text).toContain('AI Operations Center');
      expect(textBlock?.text).toContain(stored.url);
    } finally {
      await close();
    }
  });

  it('returns tool error safely on invalid signature or disallowed MIME', async () => {
    const store = new ArtifactStore({ externalUrl: 'https://mcp.kevin.net.ar', secret: 's3cr3t' });
    const pdf = store.put({ data: Buffer.from('%PDF-1.4'), mimeType: 'application/pdf' });
    const { client, close } = await connectHub(store);
    try {
      const badSig = await client.callTool({
        name: 'render_artifact',
        arguments: { url: pdf.url.replace(/sig=[^&]+/, 'sig=nope') }
      });
      expect(badSig.isError).toBe(true);

      const badMime = await client.callTool({
        name: 'render_artifact',
        arguments: { url: pdf.url }
      });
      expect(badMime.isError).toBe(true);
    } finally {
      await close();
    }
  });

  it('does not register render_artifact or UI resource when artifacts are disabled', async () => {
    const { client, close } = await connectHub(undefined);
    try {
      const { tools } = await client.listTools();
      expect(tools.find(t => t.name === 'render_artifact')).toBeUndefined();
      const { resources } = await client.listResources();
      expect(resources.find(r => r.uri === IMAGE_VIEWER_URI)).toBeUndefined();
    } finally {
      await close();
    }
  });

  it('builds self-contained HTML without external script/stylesheet URLs and includes size/content fallbacks', () => {
    const html = buildImageViewerHtml('https://mcp.kevin.net.ar');
    expect(html).not.toMatch(/<script[^>]+src=/i);
    expect(html).not.toMatch(/<link[^>]+rel=["']stylesheet["']/i);
    expect(html).toContain('params: { width, height }');
    expect(html).toContain('Array.isArray(msg.params.content)');
    const scriptMatch = /<script>([\s\S]*?)<\/script>/.exec(html);
    expect(scriptMatch).not.toBeNull();
    // Verify the emitted inline script parses cleanly as valid JS.
    expect(() => new Function(scriptMatch![1])).not.toThrow();
  });
});
