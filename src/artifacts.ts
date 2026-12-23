import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import type { CallToolResult } from '@modelcontextprotocol/server';

export interface PathMap {
  prefix: string;
  baseUrl: string;
}

export interface ArtifactStoreOptions {
  externalUrl: string;
  secret: string;
  maxMemoryBytes?: number;
  ttlMs?: number;
  textInlineMaxBytes?: number;
  dir?: string;
  pathMaps?: PathMap[];
  now?: () => number;
}

interface ArtifactEntry {
  id: string;
  mimeType: string;
  filename: string;
  size: number;
  expiresAt: number;
  inline: boolean;
  data?: Buffer;
  filePath?: string;
}

const MIME_EXTENSIONS: Record<string, string> = {
  'image/png': 'png',
  'image/jpeg': 'jpg',
  'image/gif': 'gif',
  'image/webp': 'webp',
  'image/svg+xml': 'svg',
  'audio/mpeg': 'mp3',
  'audio/wav': 'wav',
  'audio/ogg': 'ogg',
  'audio/webm': 'webm',
  'application/pdf': 'pdf',
  'application/json': 'json',
  'text/plain': 'txt',
  'text/markdown': 'md',
  'text/html': 'html',
  'text/csv': 'csv',
  'model/gltf-binary': 'glb',
  'model/stl': 'stl',
  'application/octet-stream': 'bin'
};

const INLINE_SAFE_MIMES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'audio/mpeg', 'audio/wav', 'audio/ogg']);
const ID_PATTERN = /^[a-f0-9-]{36}$/;

export function parsePathMaps(raw: string | undefined): PathMap[] {
  if (!raw?.trim()) return [];
  const maps: PathMap[] = [];
  for (const entry of raw.split(',')) {
    const trimmed = entry.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) {
      console.warn(`mcp-hub: ignoring malformed MCP_ARTIFACT_PATH_MAPS entry "${trimmed}"`);
      continue;
    }
    const prefix = path.posix.normalize(trimmed.slice(0, eq).trim());
    const baseUrl = trimmed.slice(eq + 1).trim().replace(/\/+$/, '');
    try {
      const parsed = new URL(baseUrl);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw new Error('protocol');
    } catch {
      console.warn(`mcp-hub: ignoring MCP_ARTIFACT_PATH_MAPS entry with invalid URL "${baseUrl}"`);
      continue;
    }
    maps.push({ prefix, baseUrl });
  }
  return maps.toSorted((a, b) => b.prefix.length - a.prefix.length);
}

export function isPublicHttpUrl(uri: string): boolean {
  try {
    const u = new URL(uri);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    const host = u.hostname.toLowerCase();
    if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) return false;
    if (/^(127\.|10\.|192\.168\.|169\.254\.|0\.)/.test(host)) return false;
    if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(host)) return false;
    return true;
  } catch {
    return false;
  }
}

export function mapLocalFileUrl(uri: string, pathMaps: PathMap[]): string | undefined {
  if (pathMaps.length === 0 || !uri.startsWith('file://')) return undefined;
  let localPath: string;
  try {
    localPath = path.posix.normalize(decodeURIComponent(new URL(uri).pathname));
  } catch {
    return undefined;
  }
  for (const { prefix, baseUrl } of pathMaps) {
    const normalizedPrefix = prefix.endsWith('/') ? prefix.slice(0, -1) : prefix;
    if (localPath === normalizedPrefix || localPath.startsWith(`${normalizedPrefix}/`)) {
      const rel = localPath.slice(normalizedPrefix.length).replace(/^\/+/, '');
      const encoded = rel
        .split('/')
        .map(seg => encodeURIComponent(seg))
        .join('/');
      return encoded ? `${baseUrl}/${encoded}` : baseUrl;
    }
  }
  return undefined;
}

function extensionFor(mimeType: string, fallbackName?: string): string {
  const fromName = fallbackName ? path.extname(fallbackName).replace(/^\./, '').toLowerCase() : '';
  if (fromName && /^[a-z0-9]{1,10}$/.test(fromName)) return fromName;
  const baseMime = mimeType.split(';')[0].trim().toLowerCase();
  return MIME_EXTENSIONS[baseMime] ?? 'bin';
}

function sanitizeFilename(name: string | undefined, id: string, ext: string): string {
  if (!name) return `${id}.${ext}`;
  const base = path.posix.basename(name.replace(/\\/g, '/')).replace(/[^\w.\- ]+/g, '_').trim();
  return base || `${id}.${ext}`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export class ArtifactStore {
  readonly externalUrl: string;
  readonly ttlMs: number;
  readonly textInlineMaxBytes: number;
  readonly pathMaps: PathMap[];
  private readonly secret: string;
  private readonly maxMemoryBytes: number;
  private readonly dir?: string;
  private readonly now: () => number;
  private readonly entries = new Map<string, ArtifactEntry>();
  private usedMemoryBytes = 0;
  private sweepTimer?: NodeJS.Timeout;

  constructor(options: ArtifactStoreOptions) {
    this.externalUrl = options.externalUrl.replace(/\/+$/, '');
    this.secret = options.secret;
    this.maxMemoryBytes = options.maxMemoryBytes ?? 64 * 1024 * 1024;
    this.ttlMs = options.ttlMs ?? 120 * 60_000;
    this.textInlineMaxBytes = options.textInlineMaxBytes ?? 200 * 1024;
    this.pathMaps = options.pathMaps ?? [];
    this.now = options.now ?? Date.now;
    if (options.dir) {
      this.dir = options.dir;
      fs.mkdirSync(options.dir, { recursive: true });
    }
  }

  get size(): number {
    return this.entries.size;
  }

  get memoryBytes(): number {
    return this.usedMemoryBytes;
  }

  sign(id: string, expiresAt: number): string {
    return crypto.createHmac('sha256', this.secret).update(`${id}.${expiresAt}`).digest('base64url');
  }

  verify(id: string, expParam: unknown, sigParam: unknown): boolean {
    if (!ID_PATTERN.test(id)) return false;
    if (typeof expParam !== 'string' || typeof sigParam !== 'string') return false;
    if (!/^\d+$/.test(expParam)) return false;
    const exp = Number(expParam);
    if (!Number.isSafeInteger(exp) || exp <= this.now()) return false;
    const expected = Buffer.from(this.sign(id, exp), 'utf8');
    const actual = Buffer.from(sigParam, 'utf8');
    if (expected.length !== actual.length) return false;
    return crypto.timingSafeEqual(expected, actual);
  }

  put(input: { data: Buffer; mimeType: string; filename?: string; ttlMs?: number }): {
    id: string;
    size: number;
    expiresAt: number;
    url: string;
    filename: string;
    mimeType: string;
  } {
    this.sweep();
    const id = crypto.randomUUID();
    const mimeType = (input.mimeType || 'application/octet-stream').split(';')[0].trim().toLowerCase();
    const ext = extensionFor(mimeType, input.filename);
    const filename = sanitizeFilename(input.filename, id, ext);
    const size = input.data.byteLength;
    const expiresAt = this.now() + (input.ttlMs ?? this.ttlMs);
    const inline = INLINE_SAFE_MIMES.has(mimeType);

    if (this.dir) {
      const filePath = path.join(this.dir, `${id}.${ext}`);
      fs.writeFileSync(filePath, input.data);
      this.entries.set(id, { id, mimeType, filename, size, expiresAt, inline, filePath });
    } else {
      if (size > this.maxMemoryBytes) {
        throw new Error(`Artifact (${formatBytes(size)}) exceeds memory cache limit (${formatBytes(this.maxMemoryBytes)})`);
      }
      while (this.usedMemoryBytes + size > this.maxMemoryBytes && this.entries.size > 0) {
        const oldestKey = this.entries.keys().next().value;
        if (oldestKey === undefined) break;
        this.delete(oldestKey);
      }
      this.entries.set(id, { id, mimeType, filename, size, expiresAt, inline, data: input.data });
      this.usedMemoryBytes += size;
    }

    const sig = this.sign(id, expiresAt);
    const url = `${this.externalUrl}/artifacts/${id}?exp=${expiresAt}&sig=${sig}`;
    return { id, size, expiresAt, url, filename, mimeType };
  }

  /**
   * Returns artifact metadata without reading file bytes from disk.
   * Deletes expired entries lazily just like `get()`.
   */
  inspect(id: string): { id: string; mimeType: string; filename: string; size: number; expiresAt: number; inline: boolean } | undefined {
    const entry = this.entries.get(id);
    if (!entry) return undefined;
    if (entry.expiresAt <= this.now()) {
      this.delete(id);
      return undefined;
    }
    return {
      id: entry.id,
      mimeType: entry.mimeType,
      filename: entry.filename,
      size: entry.size,
      expiresAt: entry.expiresAt,
      inline: entry.inline
    };
  }

  get(id: string): { mimeType: string; filename: string; inline: boolean; data: Buffer } | undefined {
    const entry = this.entries.get(id);
    if (!entry) return undefined;
    if (entry.expiresAt <= this.now()) {
      this.delete(id);
      return undefined;
    }
    // Refresh LRU order
    this.entries.delete(id);
    this.entries.set(id, entry);
    if (entry.data) {
      return { mimeType: entry.mimeType, filename: entry.filename, inline: entry.inline, data: entry.data };
    }
    if (entry.filePath) {
      try {
        return { mimeType: entry.mimeType, filename: entry.filename, inline: entry.inline, data: fs.readFileSync(entry.filePath) };
      } catch {
        this.delete(id);
        return undefined;
      }
    }
    return undefined;
  }

  delete(id: string): void {
    const entry = this.entries.get(id);
    if (!entry) return;
    this.entries.delete(id);
    if (entry.data) this.usedMemoryBytes = Math.max(0, this.usedMemoryBytes - entry.size);
    if (entry.filePath) {
      try {
        fs.unlinkSync(entry.filePath);
      } catch {
        // Ignore already-deleted files.
      }
    }
  }

  sweep(): number {
    const now = this.now();
    let removed = 0;
    for (const [id, entry] of this.entries) {
      if (entry.expiresAt <= now) {
        this.delete(id);
        removed++;
      }
    }
    return removed;
  }

  startSweep(intervalMs = 5 * 60_000): void {
    if (this.sweepTimer) return;
    this.sweepTimer = setInterval(() => this.sweep(), intervalMs);
    this.sweepTimer.unref();
  }

  stop(): void {
    if (this.sweepTimer) {
      clearInterval(this.sweepTimer);
      this.sweepTimer = undefined;
    }
  }
}

/**
 * Adds URL fallbacks for non-text content without replacing the MCP content
 * blocks. In particular, native `image` blocks must remain in `content` with
 * their original base64 data and MIME type: the downstream MCP host, not the
 * hub, decides whether and how to render them inline. The artifact URL is an
 * additional compatibility path for hosts that cannot render binary blocks.
 */
export function transformToolResult(result: CallToolResult, store: ArtifactStore | undefined): CallToolResult {
  if (!store || !Array.isArray(result.content) || result.content.length === 0) return result;
  const ttlMinutes = Math.max(1, Math.round(store.ttlMs / 60_000));
  const extras: Array<{ type: 'text'; text: string }> = [];

  for (const item of result.content) {
    if (!item || typeof item !== 'object') continue;
    const block = item as Record<string, unknown>;
    const type = block.type;
    if (type === 'text') continue;

    if (type === 'resource_link') {
      const uri = typeof block.uri === 'string' ? block.uri : '';
      const name = typeof block.name === 'string' ? block.name : uri;
      const mimeType = typeof block.mimeType === 'string' ? ` (${block.mimeType})` : '';
      const mapped = mapLocalFileUrl(uri, store.pathMaps);
      if (mapped) {
        extras.push({ type: 'text', text: `[File link] ${name}${mimeType}: ${mapped}` });
      } else if (isPublicHttpUrl(uri)) {
        extras.push({ type: 'text', text: `[Link] ${name}${mimeType}: ${uri}` });
      } else if (uri) {
        extras.push({ type: 'text', text: `[Resource link] ${name}${mimeType}: ${uri}` });
      }
      continue;
    }

    if (type === 'resource') {
      const res = block.resource as Record<string, unknown> | undefined;
      if (!res || typeof res !== 'object') continue;
      const uri = typeof res.uri === 'string' ? res.uri : '';
      const mimeType = typeof res.mimeType === 'string' ? res.mimeType : 'text/plain';
      const mapped = mapLocalFileUrl(uri, store.pathMaps);

      if (typeof res.text === 'string') {
        const bytes = Buffer.byteLength(res.text, 'utf8');
        if (bytes <= store.textInlineMaxBytes) {
          extras.push({
            type: 'text',
            text: `[Resource] ${uri} (${mimeType}, ${formatBytes(bytes)})\n\n${res.text}`
          });
        } else if (mapped) {
          extras.push({ type: 'text', text: `[Resource] ${uri} (${mimeType}, ${formatBytes(bytes)}): ${mapped}` });
        } else {
          try {
            const stored = store.put({ data: Buffer.from(res.text, 'utf8'), mimeType, filename: uri });
            extras.push({
              type: 'text',
              text: `[Resource file] ${stored.filename} (${stored.mimeType}, ${formatBytes(stored.size)}, expires in ${ttlMinutes}m): ${stored.url}`
            });
          } catch (error) {
            extras.push({ type: 'text', text: `[Resource] ${uri} (${mimeType}, ${formatBytes(bytes)}) — could not cache: ${(error as Error).message}` });
          }
        }
        continue;
      }

      if (typeof res.blob === 'string') {
        if (mapped) {
          extras.push({ type: 'text', text: `[File] ${uri} (${mimeType}): ${mapped}` });
          continue;
        }
        if (isPublicHttpUrl(uri)) {
          extras.push({ type: 'text', text: `[File] ${uri} (${mimeType})` });
          continue;
        }
        try {
          const buf = Buffer.from(res.blob, 'base64');
          const stored = store.put({ data: buf, mimeType, filename: uri });
          extras.push({
            type: 'text',
            text: `[File] ${stored.filename} (${stored.mimeType}, ${formatBytes(stored.size)}, expires in ${ttlMinutes}m): ${stored.url}`
          });
        } catch (error) {
          extras.push({ type: 'text', text: `[File] ${uri} (${mimeType}) — could not cache: ${(error as Error).message}` });
        }
        continue;
      }

      if (mapped) extras.push({ type: 'text', text: `[Resource] ${uri} (${mimeType}): ${mapped}` });
      else if (isPublicHttpUrl(uri)) extras.push({ type: 'text', text: `[Resource] ${uri} (${mimeType})` });
      continue;
    }

    if ((type === 'image' || type === 'audio') && typeof block.data === 'string') {
      const defaultMime = type === 'image' ? 'image/png' : 'audio/mpeg';
      const mimeType = typeof block.mimeType === 'string' ? block.mimeType : defaultMime;
      try {
        const buf = Buffer.from(block.data, 'base64');
        const stored = store.put({ data: buf, mimeType });
        const label = type === 'image' ? 'Image' : 'Audio';
        extras.push({
          type: 'text',
          text: `[${label}] ${stored.mimeType} (${formatBytes(stored.size)}, expires in ${ttlMinutes}m): ${stored.url}`
        });
      } catch (error) {
        extras.push({ type: 'text', text: `[${type}] ${mimeType} — could not cache: ${(error as Error).message}` });
      }
    }
  }

  if (extras.length === 0) return result;
  return { ...result, content: [...result.content, ...extras] };
}

export function createArtifactRoutes(store: ArtifactStore) {
  const router = express.Router();
  router.get('/:id', (req, res) => {
    const id = String(req.params.id);
    if (!store.verify(id, req.query.exp, req.query.sig)) {
      res.status(403).type('text/plain').send('Forbidden or expired artifact link');
      return;
    }
    const artifact = store.get(id);
    if (!artifact) {
      res.status(404).type('text/plain').send('Artifact not found or expired');
      return;
    }
    const safeName = artifact.filename.replace(/["\\\r\n]/g, '_');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'private, no-store');
    res.setHeader('Content-Type', artifact.mimeType);
    res.setHeader('Content-Disposition', `${artifact.inline ? 'inline' : 'attachment'}; filename="${safeName}"`);
    res.status(200).send(artifact.data);
  });
  return router;
}
