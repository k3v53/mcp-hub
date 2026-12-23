import { describe, expect, it } from 'vitest';
import express from 'express';
import request from 'supertest';
import type { CallToolResult } from '@modelcontextprotocol/server';
import {
  ArtifactStore,
  createArtifactRoutes,
  isPublicHttpUrl,
  mapLocalFileUrl,
  parsePathMaps,
  transformToolResult
} from '../src/artifacts.js';

const SECRET = 'test-secret-key-for-hmac';
const EXTERNAL_URL = 'https://mcp.example.test';

describe('artifacts helpers', () => {
  it('parses path maps and prefers longest matching prefix', () => {
    const maps = parsePathMaps('/mnt/nas=https://nas.example.test, /mnt/nas/3d=https://3d.example.test/');
    expect(maps).toHaveLength(2);
    expect(mapLocalFileUrl('file:///mnt/nas/3d/my%20part.stl', maps)).toBe('https://3d.example.test/my%20part.stl');
    expect(mapLocalFileUrl('file:///mnt/nas/doc.pdf', maps)).toBe('https://nas.example.test/doc.pdf');
    expect(mapLocalFileUrl('file:///other/file.txt', maps)).toBeUndefined();
  });

  it('distinguishes public HTTP(S) URLs from local/private ones', () => {
    expect(isPublicHttpUrl('https://github.com/k3v53/mcp-hub')).toBe(true);
    expect(isPublicHttpUrl('http://10.42.0.10/file.png')).toBe(false);
    expect(isPublicHttpUrl('http://192.168.1.5/file.png')).toBe(false);
    expect(isPublicHttpUrl('http://localhost:3000/file.png')).toBe(false);
    expect(isPublicHttpUrl('http://sculta-mcp.kevin.svc.cluster.local/x')).toBe(false);
    expect(isPublicHttpUrl('file:///tmp/a.png')).toBe(false);
  });
});

describe('ArtifactStore and transformToolResult', () => {
  it('flattens inline text resources while preserving the original block', () => {
    const store = new ArtifactStore({ externalUrl: EXTERNAL_URL, secret: SECRET });
    const input: CallToolResult = {
      content: [
        { type: 'text', text: 'downloaded' },
        { type: 'resource', resource: { uri: 'repo://src/index.ts', mimeType: 'text/typescript', text: 'export const x = 1;' } }
      ]
    };
    const out = transformToolResult(input, store);
    expect(out.content).toHaveLength(3);
    expect(out.content[0]).toEqual(input.content[0]);
    expect(out.content[1]).toEqual(input.content[1]);
    expect(out.content[2]).toEqual({
      type: 'text',
      text: '[Resource] repo://src/index.ts (text/typescript, 19 B)\n\nexport const x = 1;'
    });
  });

  it('maps resource_link and file:// blobs without storing bytes', () => {
    const store = new ArtifactStore({
      externalUrl: EXTERNAL_URL,
      secret: SECRET,
      pathMaps: parsePathMaps('/mnt/nas-kevin=https://files.example.test')
    });
    const input: CallToolResult = {
      content: [
        { type: 'resource_link', uri: 'https://example.test/manual.pdf', name: 'manual.pdf', mimeType: 'application/pdf' },
        { type: 'resource', resource: { uri: 'file:///mnt/nas-kevin/Docs/pieza.stl', mimeType: 'model/stl', blob: Buffer.from('abc').toString('base64') } }
      ]
    };
    const out = transformToolResult(input, store);
    expect(store.size).toBe(0);
    expect(out.content[2]).toEqual({ type: 'text', text: '[Link] manual.pdf (application/pdf): https://example.test/manual.pdf' });
    expect(out.content[3]).toEqual({ type: 'text', text: '[File] file:///mnt/nas-kevin/Docs/pieza.stl (model/stl): https://files.example.test/Docs/pieza.stl' });
  });

  it('stores inline images in RAM, evicts LRU, and serves signed URLs', async () => {
    let now = 1_700_000_000_000;
    const store = new ArtifactStore({
      externalUrl: EXTERNAL_URL,
      secret: SECRET,
      maxMemoryBytes: 10,
      ttlMs: 60_000,
      now: () => now
    });
    const app = express();
    app.use('/artifacts', createArtifactRoutes(store));

    const png1 = Buffer.from('123456');
    const result = transformToolResult(
      { content: [{ type: 'image', data: png1.toString('base64'), mimeType: 'image/png' }] },
      store
    );
    expect(result.content).toHaveLength(2);
    expect(result.content[0]).toEqual({ type: 'image', data: png1.toString('base64'), mimeType: 'image/png' });
    const text = (result.content[1] as { type: 'text'; text: string }).text;
    const match = text.match(/https:\/\/mcp\.example\.test(\/artifacts\/[^\s]+)/);
    expect(match).not.toBeNull();
    const urlPath = match![1];

    // Valid signature serves inline image
    const ok = await request(app).get(urlPath);
    expect(ok.status).toBe(200);
    expect(ok.headers['content-type']).toContain('image/png');
    expect(ok.headers['content-disposition']).toContain('inline');
    expect(ok.headers['x-content-type-options']).toBe('nosniff');
    expect(Buffer.from(ok.body)).toEqual(png1);

    // Tampered signature -> 403
    const bad = await request(app).get(`${urlPath}x`);
    expect(bad.status).toBe(403);

    // LRU eviction when exceeding maxMemoryBytes
    store.put({ data: Buffer.from('abcdef'), mimeType: 'image/png' });
    const evicted = await request(app).get(urlPath);
    expect(evicted.status).toBe(404);

    // Expiration -> 403
    now += 120_000;
    const expired = await request(app).get(urlPath);
    expect(expired.status).toBe(403);
  });
});
