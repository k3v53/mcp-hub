import fs from 'node:fs';
import https from 'node:https';
import type { KubernetesScaleConfig } from '../config.js';
import { KUBERNETES_POLL_INTERVAL_MS, KUBERNETES_REQUEST_TIMEOUT_MS } from '../timings.js';

const SERVICE_ACCOUNT_DIR = '/var/run/secrets/kubernetes.io/serviceaccount';
/** A Deployment object is a few KiB; anything near this is not one. */
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;

/** What the scaler needs to know about a Deployment. */
export interface DeploymentState {
  /** `spec.replicas`: how many the Deployment is asked to run. */
  desired: number;
  /** `status.readyReplicas`. */
  ready: number;
  /** The Deployment controller has seen the latest spec (`observedGeneration >= generation`). */
  observed: boolean;
}

/**
 * The two Kubernetes calls scale-to-zero needs, and nothing else.
 *
 * Narrow on purpose: the hub's ServiceAccount only has to be granted `get` on
 * `deployments` and `get`/`patch` on `deployments/scale`, and an interface this
 * small is also what a test replaces.
 */
export interface KubeApi {
  /** The namespace the hub itself runs in, when it runs in a cluster at all. */
  ownNamespace(): string | undefined;
  getDeployment(namespace: string, name: string): Promise<DeploymentState>;
  setReplicas(namespace: string, name: string, replicas: number): Promise<void>;
}

function deploymentPath(namespace: string, name: string): string {
  return `/apis/apps/v1/namespaces/${encodeURIComponent(namespace)}/deployments/${encodeURIComponent(name)}`;
}

/** The `message` of a Kubernetes Status object, or the start of whatever came back. */
function apiMessage(text: string): string {
  try {
    const status = JSON.parse(text) as { message?: unknown };
    if (typeof status.message === 'string') return status.message.slice(0, 300);
  } catch {
    // not JSON: fall through
  }
  return text.slice(0, 200);
}

/**
 * Talks to the API server of the cluster the hub runs in, with the pod's own
 * ServiceAccount. Plain `node:https`: the CA is the one mounted next to the
 * token, and no client library is worth a new runtime dependency for two calls.
 */
export class InClusterKubeApi implements KubeApi {
  private ca?: Buffer;

  constructor(
    private readonly env: NodeJS.ProcessEnv = process.env,
    private readonly dir: string = SERVICE_ACCOUNT_DIR
  ) {}

  ownNamespace(): string | undefined {
    try {
      return fs.readFileSync(`${this.dir}/namespace`, 'utf8').trim() || undefined;
    } catch {
      return undefined;
    }
  }

  async getDeployment(namespace: string, name: string): Promise<DeploymentState> {
    const body = await this.request('GET', deploymentPath(namespace, name));
    const deployment = JSON.parse(body) as {
      metadata?: { generation?: number };
      spec?: { replicas?: number };
      status?: { readyReplicas?: number; observedGeneration?: number };
    };
    return {
      desired: deployment.spec?.replicas ?? 1,
      ready: deployment.status?.readyReplicas ?? 0,
      observed: (deployment.status?.observedGeneration ?? 0) >= (deployment.metadata?.generation ?? 0)
    };
  }

  async setReplicas(namespace: string, name: string, replicas: number): Promise<void> {
    await this.request('PATCH', `${deploymentPath(namespace, name)}/scale`, JSON.stringify({ spec: { replicas } }), 'application/merge-patch+json');
  }

  private request(method: string, path: string, body?: string, contentType = 'application/json'): Promise<string> {
    const host = this.env.KUBERNETES_SERVICE_HOST;
    if (!host) return Promise.reject(new Error('not running in a Kubernetes cluster (KUBERNETES_SERVICE_HOST is not set)'));
    const port = Number(this.env.KUBERNETES_SERVICE_PORT_HTTPS ?? this.env.KUBERNETES_SERVICE_PORT ?? '443');
    let token: string;
    try {
      // Read on every request: projected tokens rotate.
      token = fs.readFileSync(`${this.dir}/token`, 'utf8').trim();
      this.ca ??= fs.readFileSync(`${this.dir}/ca.crt`);
    } catch (error) {
      return Promise.reject(new Error(`cannot read the ServiceAccount credentials: ${(error as Error).message}`));
    }
    return new Promise((resolve, reject) => {
      const req = https.request(
        {
          host,
          port,
          method,
          path,
          ca: this.ca,
          timeout: KUBERNETES_REQUEST_TIMEOUT_MS,
          headers: {
            Authorization: `Bearer ${token}`,
            Accept: 'application/json',
            ...(body !== undefined ? { 'Content-Type': contentType, 'Content-Length': Buffer.byteLength(body) } : {})
          }
        },
        res => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size > MAX_RESPONSE_BYTES) {
              req.destroy(new Error('response too large'));
              return;
            }
            chunks.push(chunk);
          });
          res.on('end', () => {
            const text = Buffer.concat(chunks).toString('utf8');
            const status = res.statusCode ?? 0;
            if (status >= 200 && status < 300) resolve(text);
            else reject(new Error(`Kubernetes API ${method} ${path}: ${status} ${apiMessage(text)}`));
          });
        }
      );
      req.on('timeout', () => req.destroy(new Error('Kubernetes API request timed out')));
      req.on('error', reject);
      if (body !== undefined) req.write(body);
      req.end();
    });
  }
}

/**
 * Scale-to-zero for one remote server whose process is a Deployment.
 *
 * `up()` makes sure the Deployment runs and waits until a replica is ready;
 * `down()` sets it to zero. Calls are serialised: a wake that arrives while the
 * previous sleep is still on its way to the API server queues behind it, so the
 * last request always wins and the Deployment never ends up at zero under a
 * server the hub believes is up.
 *
 * Only a Deployment that is at zero is scaled up. One somebody else already
 * runs — or runs at more replicas than configured — is left as it is.
 */
export class KubernetesScaler {
  private chain: Promise<void> = Promise.resolve();

  constructor(
    private readonly server: string,
    private readonly config: KubernetesScaleConfig,
    private readonly api: KubeApi,
    private readonly pollMs: number = KUBERNETES_POLL_INTERVAL_MS
  ) {}

  up(): Promise<void> {
    return this.enqueue(() => this.scaleUp());
  }

  down(): Promise<void> {
    return this.enqueue(() => this.scaleDown());
  }

  private enqueue(work: () => Promise<void>): Promise<void> {
    const run = this.chain.then(work);
    // The chain itself never rejects, so one failure cannot poison the next call.
    this.chain = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  private target(): { namespace: string; name: string } {
    const namespace = this.config.namespace ?? this.api.ownNamespace();
    if (!namespace) throw new Error('no "namespace" configured and the hub is not running in a cluster');
    return { namespace, name: this.config.deployment };
  }

  private async scaleUp(): Promise<void> {
    const { namespace, name } = this.target();
    let current = await this.api.getDeployment(namespace, name);
    if (current.desired < 1) {
      await this.api.setReplicas(namespace, name, this.config.replicas);
      console.log(`[${this.server}] scaling ${namespace}/${name} to ${this.config.replicas}`);
      current = await this.api.getDeployment(namespace, name);
    }
    const deadline = Date.now() + this.config.readyTimeoutMs;
    while (!(current.observed && current.desired >= 1 && current.ready >= 1)) {
      if (Date.now() >= deadline) {
        throw new Error(`deployment ${namespace}/${name} had no ready replica after ${Math.round(this.config.readyTimeoutMs / 1000)}s`);
      }
      await new Promise(resolve => setTimeout(resolve, this.pollMs));
      current = await this.api.getDeployment(namespace, name);
    }
  }

  private async scaleDown(): Promise<void> {
    const { namespace, name } = this.target();
    const current = await this.api.getDeployment(namespace, name);
    if (current.desired === 0) return;
    await this.api.setReplicas(namespace, name, 0);
    console.log(`[${this.server}] scaled ${namespace}/${name} to 0`);
  }
}
