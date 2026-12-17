import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { parseConfig } from '../src/config.js';
import type { KubernetesScaleConfig, RemoteServerConfig } from '../src/config.js';
import { KubernetesScaler } from '../src/lifecycle/kubernetes.js';
import type { DeploymentState, KubeApi } from '../src/lifecycle/kubernetes.js';
import { ManagedServer, Supervisor } from '../src/supervisor.js';
import { ToolCache } from '../src/tool-cache.js';

/**
 * Scale-to-zero for a remote server whose process is a Deployment.
 *
 * The cluster is a fake behind the same two-call interface the hub uses, wired
 * to a real Streamable HTTP upstream that only listens while the fake says a
 * replica is running — so "scaled to zero" is observable as a refused
 * connection, not just as a recorded call.
 */

const cleanups: Array<() => Promise<void> | void> = [];

beforeEach(() => {
  vi.spyOn(console, 'log').mockImplementation(() => {});
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(async () => {
  while (cleanups.length) await cleanups.pop()!();
  vi.restoreAllMocks();
});

async function until(predicate: () => boolean, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error('condition not reached in time');
    await new Promise(resolve => setTimeout(resolve, 10));
  }
}

class FakeCluster implements KubeApi {
  replicas: number;
  ready: number;
  calls: string[] = [];
  failScale?: Error;
  /** Latency of a scale request, to make interleavings possible. */
  latencyMs = 0;
  onReplicas?: (replicas: number) => Promise<void>;
  private pending = 0;

  /** \`warmup\`: reads that report no ready replica after a scale-up; Infinity means never ready. */
  constructor(
    replicas = 0,
    private readonly warmup = 0,
    private readonly own: string | null = 'own-ns'
  ) {
    this.replicas = replicas;
    this.ready = replicas;
  }

  ownNamespace(): string | undefined {
    return this.own ?? undefined;
  }

  async getDeployment(namespace: string, name: string): Promise<DeploymentState> {
    this.calls.push(`get ${namespace}/${name}`);
    if (this.replicas > 0 && this.ready === 0) {
      if (this.pending > 0) this.pending--;
      else this.ready = this.replicas;
    }
    return { desired: this.replicas, ready: this.ready, observed: true };
  }

  async setReplicas(namespace: string, name: string, replicas: number): Promise<void> {
    this.calls.push(`scale ${namespace}/${name} ${replicas}`);
    if (this.latencyMs > 0) await new Promise(resolve => setTimeout(resolve, this.latencyMs));
    if (this.failScale) throw this.failScale;
    this.replicas = replicas;
    this.ready = 0;
    this.pending = this.warmup;
    await this.onReplicas?.(replicas);
  }

  get scaleCalls(): string[] {
    return this.calls.filter(call => call.startsWith('scale '));
  }
}

async function freePort(): Promise<number> {
  const probe = http.createServer();
  await new Promise<void>(resolve => probe.listen(0, '127.0.0.1', resolve));
  const { port } = probe.address() as AddressInfo;
  await new Promise<void>(resolve => probe.close(() => resolve()));
  return port;
}

/** A hand-written Streamable HTTP MCP server on a fixed port that can be started and stopped. */
function mockUpstream(port: number) {
  let server: http.Server | undefined;
  const handler: http.RequestListener = (req, res) => {
    if (req.method !== 'POST') {
      res.writeHead(req.method === 'DELETE' ? 200 : 405).end();
      return;
    }
    let body = '';
    req.on('data', chunk => (body += chunk));
    req.on('end', () => {
      const message = JSON.parse(body) as { id?: string | number; method: string };
      if (message.id === undefined) {
        res.writeHead(202).end();
        return;
      }
      const send = (payload: object) => {
        res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 'session-1' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: message.id, ...payload }));
      };
      switch (message.method) {
        case 'initialize':
          send({ result: { protocolVersion: '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 'echo-upstream', version: '1.0.0' } } });
          return;
        case 'tools/list':
          send({ result: { tools: [{ name: 'echo', inputSchema: { type: 'object' } }] } });
          return;
        case 'ping':
          send({ result: {} });
          return;
        default:
          send({ error: { code: -32601, message: `Method not found: ${message.method}` } });
      }
    });
  };
  const upstream = {
    url: `http://127.0.0.1:${port}/mcp`,
    get running(): boolean {
      return server !== undefined;
    },
    async listen(): Promise<void> {
      if (server) return;
      const listening = http.createServer(handler);
      await new Promise<void>((resolve, reject) => {
        listening.once('error', reject);
        listening.listen(port, '127.0.0.1', resolve);
      });
      server = listening;
    },
    async close(): Promise<void> {
      const closing = server;
      server = undefined;
      if (!closing) return;
      closing.closeAllConnections();
      await new Promise<void>(resolve => closing.close(() => resolve()));
    }
  };
  cleanups.push(() => upstream.close());
  return upstream;
}

/** A cluster whose Deployment starts and stops the upstream, as a real one would. */
async function world(initialReplicas = 0, warmup = 0) {
  const upstream = mockUpstream(await freePort());
  const cluster = new FakeCluster(initialReplicas, warmup);
  cluster.onReplicas = replicas => (replicas > 0 ? upstream.listen() : upstream.close());
  if (initialReplicas > 0) await upstream.listen();
  return { cluster, upstream };
}

const scaleConfig = (overrides: Partial<KubernetesScaleConfig> = {}): KubernetesScaleConfig => ({
  deployment: 'echo',
  namespace: 'tools',
  replicas: 1,
  readyTimeoutMs: 5_000,
  ...overrides
});

function remoteConfig(url: string, kubernetes: KubernetesScaleConfig = scaleConfig()): RemoteServerConfig {
  return { kind: 'remote', transport: 'http', url, headers: {}, hub: true, kubernetes };
}

function hubConfig(url: string, extra: Record<string, unknown> = {}) {
  return parseConfig(
    JSON.stringify({ mcpServers: { echo: { type: 'http', url, kubernetes: { deployment: 'echo', namespace: 'tools', readyTimeoutSeconds: 5 }, ...extra } } }),
    {}
  );
}

describe('"kubernetes" in the config', () => {
  const parse = (entry: Record<string, unknown>) => parseConfig(JSON.stringify({ mcpServers: { a: entry } }), {});
  const http_ = { type: 'http', url: 'http://a.tools.svc:8080/mcp' };

  it('parses a block, with the namespace left to the hub and the rest defaulted', () => {
    const cfg = parse({ ...http_, kubernetes: { deployment: 'a-mcp' } }).get('a') as RemoteServerConfig;
    expect(cfg.kubernetes).toEqual({ deployment: 'a-mcp', replicas: 1, readyTimeoutMs: 120_000 });
  });

  it('takes every field, and lets keepAlive and idleMinutes through only with the block', () => {
    const cfg = parse({
      ...http_,
      idleMinutes: 15,
      kubernetes: { deployment: 'a-mcp', namespace: 'tools', replicas: 2, readyTimeoutSeconds: 30 }
    }).get('a') as RemoteServerConfig;
    expect(cfg.kubernetes).toEqual({ deployment: 'a-mcp', namespace: 'tools', replicas: 2, readyTimeoutMs: 30_000 });
    expect(cfg.idleMinutes).toBe(15);
    expect((parse({ ...http_, keepAlive: true, kubernetes: { deployment: 'a-mcp' } }).get('a') as RemoteServerConfig).keepAlive).toBe(true);
  });

  it.each([
    [{ ...http_, kubernetes: 'a-mcp' }, 'must be an object'],
    [{ ...http_, kubernetes: {} }, '"kubernetes.deployment"'],
    [{ ...http_, kubernetes: { deployment: 'Not_A_Name' } }, '"kubernetes.deployment"'],
    [{ ...http_, kubernetes: { deployment: 'a', namespace: 'Bad Ns' } }, '"kubernetes.namespace"'],
    [{ ...http_, kubernetes: { deployment: 'a', replicas: 0 } }, '"kubernetes.replicas"'],
    [{ ...http_, kubernetes: { deployment: 'a', readyTimeoutSeconds: 1 } }, '"kubernetes.readyTimeoutSeconds"'],
    [{ ...http_, kubernetes: { deployment: 'a', replica: 2 } }, 'unknown "kubernetes" field(s) "replica"'],
    [{ ...http_, keepAlive: true, idleMinutes: 5, kubernetes: { deployment: 'a' } }, 'mutually exclusive'],
    [{ ...http_, keepAlive: true }, 'only supported on stdio and docker'],
    [{ command: 'x', kubernetes: { deployment: 'a' } }, 'only supported on http and sse'],
    [{ type: 'docker', image: 'x', kubernetes: { deployment: 'a' } }, 'only supported on http and sse'],
    [{ type: 'unix', socket: '/tmp/x.sock', kubernetes: { deployment: 'a' } }, 'only supported on http and sse']
  ])('rejects %j', (entry, message) => {
    expect(() => parse(entry as Record<string, unknown>)).toThrow(message);
  });
});

describe('KubernetesScaler', () => {
  const scaler = (cluster: KubeApi, config = scaleConfig()) => new KubernetesScaler('echo', config, cluster, 2);

  it('scales a Deployment at zero up and waits for a ready replica', async () => {
    const cluster = new FakeCluster(0, 3);
    await scaler(cluster).up();
    expect(cluster.scaleCalls).toEqual(['scale tools/echo 1']);
    expect(cluster.ready).toBe(1);
  });

  it('scales up to the configured replica count', async () => {
    const cluster = new FakeCluster(0);
    await scaler(cluster, scaleConfig({ replicas: 3 })).up();
    expect(cluster.scaleCalls).toEqual(['scale tools/echo 3']);
  });

  it('leaves a Deployment that already runs alone', async () => {
    const cluster = new FakeCluster(2);
    await scaler(cluster).up();
    expect(cluster.scaleCalls).toEqual([]);
  });

  it('fails when no replica becomes ready in time', async () => {
    const cluster = new FakeCluster(0, Infinity);
    await expect(scaler(cluster, scaleConfig({ readyTimeoutMs: 40 })).up()).rejects.toThrow('tools/echo had no ready replica');
  });

  it('scales down once and leaves a Deployment at zero alone', async () => {
    const cluster = new FakeCluster(1);
    const s = scaler(cluster);
    await s.down();
    await s.down();
    expect(cluster.scaleCalls).toEqual(['scale tools/echo 0']);
  });

  it('uses the hub\'s own namespace when none is configured, and says so when there is none', async () => {
    const cluster = new FakeCluster(1);
    await scaler(cluster, scaleConfig({ namespace: undefined })).up();
    expect(cluster.calls[0]).toBe('get own-ns/echo');
    await expect(scaler(new FakeCluster(1, 0, null), scaleConfig({ namespace: undefined })).up()).rejects.toThrow('no "namespace" configured');
  });

  it('runs a wake that arrives during a sleep after it, so the last request wins', async () => {
    const cluster = new FakeCluster(1);
    cluster.latencyMs = 25;
    const s = scaler(cluster);
    await Promise.all([s.down(), s.up()]);
    expect(cluster.scaleCalls).toEqual(['scale tools/echo 0', 'scale tools/echo 1']);
    expect(cluster.replicas).toBe(1);
  });

  it('keeps working after a failed call', async () => {
    const cluster = new FakeCluster(0);
    cluster.failScale = new Error('forbidden');
    const s = scaler(cluster);
    await expect(s.up()).rejects.toThrow('forbidden');
    cluster.failScale = undefined;
    await s.up();
    expect(cluster.replicas).toBe(1);
  });
});

describe('ManagedServer with a Kubernetes lifecycle', () => {
  it('scales up to start, keeps its snapshot, and scales to zero on sleep and back on wake', async () => {
    const { cluster, upstream } = await world();
    const lifecycle = new KubernetesScaler('echo', scaleConfig(), cluster, 2);
    const server = new ManagedServer('echo', remoteConfig(upstream.url), { onDemand: true, idleMs: 60_000, lifecycle, pingIntervalMs: 0 });
    cleanups.push(() => server.stop());

    await server.start();
    expect(server.state).toBe('up');
    expect(cluster.replicas).toBe(1);
    expect(upstream.running).toBe(true);
    expect(server.tools.map(tool => tool.name)).toEqual(['echo']);

    await server.sleep();
    expect(server.state).toBe('sleeping');
    expect(cluster.replicas).toBe(0);
    expect(upstream.running).toBe(false);
    expect(server.hasSnapshot).toBe(true);

    await server.wake();
    expect(server.state).toBe('up');
    expect(cluster.replicas).toBe(1);
    expect(upstream.running).toBe(true);
  });

  it('treats a scale-up that the API refuses like any failed start', async () => {
    const { cluster, upstream } = await world();
    cluster.failScale = new Error('forbidden: cannot patch deployments/scale');
    const lifecycle = new KubernetesScaler('echo', scaleConfig(), cluster, 2);
    const server = new ManagedServer('echo', remoteConfig(upstream.url), { onDemand: true, idleMs: 60_000, lifecycle, backoffInitialMs: 60_000, pingIntervalMs: 0 });
    cleanups.push(() => server.stop());

    await server.start();
    expect(server.state).toBe('down');
    expect(server.lastError).toContain('forbidden: cannot patch deployments/scale');
  });

  it('scales a server nobody asked for back to zero when it gives up', async () => {
    const { cluster, upstream } = await world(0, Infinity);
    const lifecycle = new KubernetesScaler('echo', scaleConfig({ readyTimeoutMs: 30 }), cluster, 5);
    const server = new ManagedServer('echo', remoteConfig(upstream.url), {
      onDemand: true,
      idleMs: 60_000,
      lifecycle,
      maxUnusedRestarts: 0,
      backoffInitialMs: 5,
      pingIntervalMs: 0
    });
    cleanups.push(() => server.stop());

    void server.start();
    await until(() => server.state === 'sleeping' && cluster.replicas === 0);
    expect(cluster.scaleCalls).toEqual(['scale tools/echo 1', 'scale tools/echo 0']);
  });

  it('without onDemand only ever brings the Deployment up', async () => {
    const { cluster, upstream } = await world();
    const lifecycle = new KubernetesScaler('echo', scaleConfig(), cluster, 2);
    const server = new ManagedServer('echo', remoteConfig(upstream.url), { lifecycle, pingIntervalMs: 0 });
    cleanups.push(() => server.stop());

    await server.start();
    expect(server.state).toBe('up');
    expect(cluster.replicas).toBe(1);
    await expect(server.recycle()).resolves.toBe('kept');
    expect(cluster.replicas).toBe(1);
  });

  it('recycle() puts an on-demand remote server to sleep', async () => {
    const { cluster, upstream } = await world();
    const lifecycle = new KubernetesScaler('echo', scaleConfig(), cluster, 2);
    const server = new ManagedServer('echo', remoteConfig(upstream.url), { onDemand: true, idleMs: 60_000, lifecycle, pingIntervalMs: 0 });
    cleanups.push(() => server.stop());

    await server.start();
    await expect(server.recycle()).resolves.toBe('slept');
    expect(cluster.replicas).toBe(0);
  });
});

describe('Supervisor with a "kubernetes" server', () => {
  it('warm-starts, idles out to zero replicas, and wakes on use', async () => {
    const { cluster, upstream } = await world();
    const supervisor = new Supervisor(hubConfig(upstream.url), { idleTimeoutMs: 300, sweepIntervalMs: 50, kubeApi: cluster });
    cleanups.push(() => supervisor.stop());
    supervisor.start();
    await supervisor.waitUntilSettled();

    const managed = supervisor.get('echo')!;
    expect(managed.onDemand).toBe(true);
    expect(managed.state).toBe('up');
    expect(cluster.replicas).toBe(1);

    await until(() => managed.state === 'sleeping' && cluster.replicas === 0);
    expect(upstream.running).toBe(false);

    await managed.wake();
    expect(managed.state).toBe('up');
    expect(cluster.replicas).toBe(1);
  });

  it('boots a cached server asleep and scales down a Deployment the previous hub left running', async () => {
    const { cluster, upstream } = await world(1);
    const config = hubConfig(upstream.url);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-hub-k8s-'));
    cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));
    const cache = new ToolCache(path.join(dir, 'tool-cache.json'));
    cache.put('echo', {
      fingerprint: ToolCache.fingerprint(config.get('echo')!),
      serverInfo: { name: 'echo-upstream', version: '1.0.0' },
      capabilities: { tools: {} },
      tools: [{ name: 'echo', inputSchema: { type: 'object' } }],
      updatedAt: new Date().toISOString()
    });
    const supervisor = new Supervisor(config, { idleTimeoutMinutes: 60, cache, kubeApi: cluster });
    cleanups.push(() => supervisor.stop());
    supervisor.start();
    await supervisor.waitUntilSettled();

    expect(supervisor.get('echo')!.state).toBe('sleeping');
    await until(() => cluster.replicas === 0);

    await supervisor.get('echo')!.wake();
    expect(supervisor.get('echo')!.state).toBe('up');
    expect(cluster.replicas).toBe(1);
  });

  it('keepAlive scales the Deployment up on start and never lets it sleep', async () => {
    const { cluster, upstream } = await world();
    const supervisor = new Supervisor(hubConfig(upstream.url, { keepAlive: true }), { idleTimeoutMs: 100, sweepIntervalMs: 20, kubeApi: cluster });
    cleanups.push(() => supervisor.stop());
    supervisor.start();
    await supervisor.waitUntilSettled();

    const managed = supervisor.get('echo')!;
    expect(managed.onDemand).toBe(false);
    expect(managed.state).toBe('up');
    expect(cluster.replicas).toBe(1);
    await new Promise(resolve => setTimeout(resolve, 400));
    expect(managed.state).toBe('up');
    expect(cluster.replicas).toBe(1);
  });
});
