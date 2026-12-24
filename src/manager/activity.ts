import { logSafe } from '../auth/text.js';

export type ClientActivityType = 'auth' | 'token' | 'mcp_call' | 'unlock';
export type ClientActivityOutcome = 'ok' | 'denied' | 'error';

export interface ClientActivityEvent {
  timestamp: number; // epoch ms
  type: ClientActivityType;
  resource?: string;
  outcome: ClientActivityOutcome;
  ip?: string;
  userAgent?: string;
}

export interface ClientActivityInput {
  timestamp?: number;
  type: ClientActivityType;
  resource?: string;
  outcome: ClientActivityOutcome;
  ip?: string;
  userAgent?: string;
}

export const MAX_EVENTS_PER_CLIENT = 50;
const MAX_TRACKED_CLIENTS = 500;
const MAX_USER_AGENT_LENGTH = 80;
const MAX_RESOURCE_LENGTH = 120;

/** Compact, control-char-safe summary of a User-Agent header. */
export function summarizeUserAgent(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const cleaned = logSafe(raw).trim();
  if (!cleaned) return undefined;
  return cleaned.length > MAX_USER_AGENT_LENGTH ? `${cleaned.slice(0, MAX_USER_AGENT_LENGTH - 1)}…` : cleaned;
}

function clampField(raw: string | undefined, max: number): string | undefined {
  if (!raw) return undefined;
  const cleaned = logSafe(raw).trim();
  if (!cleaned) return undefined;
  return cleaned.length > max ? `${cleaned.slice(0, max - 1)}…` : cleaned;
}

interface RingEntry {
  events: ClientActivityEvent[];
  lastUpdatedAt: number;
}

/**
 * Lightweight, strictly in-memory ring buffer of recent client activity.
 *
 * Deliberately never touches disk (`state.json`) so request-path hooks cannot
 * add latency or write amplification. Keeps at most `maxPerClient` events per
 * client and evicts the least-recently-updated client when over `maxClients`.
 */
export class ClientActivityLog {
  private readonly entries = new Map<string, RingEntry>();

  constructor(
    private readonly maxPerClient: number = MAX_EVENTS_PER_CLIENT,
    private readonly maxClients: number = MAX_TRACKED_CLIENTS
  ) {}

  record(clientId: string, input: ClientActivityInput): void {
    if (!clientId) return;
    const timestamp = input.timestamp ?? Date.now();
    const resource = clampField(input.resource, MAX_RESOURCE_LENGTH);
    const ip = clampField(input.ip, 64);
    const userAgent = summarizeUserAgent(input.userAgent);
    const event: ClientActivityEvent = {
      timestamp,
      type: input.type,
      outcome: input.outcome,
      ...(resource ? { resource } : {}),
      ...(ip ? { ip } : {}),
      ...(userAgent ? { userAgent } : {})
    };

    let entry = this.entries.get(clientId);
    if (!entry) {
      entry = { events: [], lastUpdatedAt: timestamp };
      this.entries.set(clientId, entry);
      this.evictIfNeeded();
    } else {
      // Refresh insertion order for O(1) LRU eviction.
      this.entries.delete(clientId);
      entry.lastUpdatedAt = timestamp;
      this.entries.set(clientId, entry);
    }

    entry.events.push(event);
    if (entry.events.length > this.maxPerClient) {
      entry.events.splice(0, entry.events.length - this.maxPerClient);
    }
  }

  /** Returns events for `clientId`, newest first. */
  list(clientId: string, limit = this.maxPerClient): ClientActivityEvent[] {
    const entry = this.entries.get(clientId);
    if (!entry || entry.events.length === 0 || limit <= 0) return [];
    const slice = entry.events.slice(-limit);
    slice.reverse();
    return slice;
  }

  /** Most recent event for `clientId`, if any. */
  latest(clientId: string): ClientActivityEvent | undefined {
    const entry = this.entries.get(clientId);
    if (!entry || entry.events.length === 0) return undefined;
    return entry.events[entry.events.length - 1];
  }

  clear(clientId?: string): void {
    if (clientId === undefined) {
      this.entries.clear();
      return;
    }
    this.entries.delete(clientId);
  }

  get size(): number {
    return this.entries.size;
  }

  private evictIfNeeded(): void {
    while (this.entries.size > this.maxClients) {
      const oldest = this.entries.keys().next();
      if (oldest.done) break;
      this.entries.delete(oldest.value);
    }
  }
}

export function createClientActivityLog(maxPerClient = MAX_EVENTS_PER_CLIENT, maxClients = MAX_TRACKED_CLIENTS): ClientActivityLog {
  return new ClientActivityLog(maxPerClient, maxClients);
}
