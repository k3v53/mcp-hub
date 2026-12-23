# Architecture

What actually happens between an HTTP request arriving and a tool result going
back out.

## One process, four parts

<figure class="hub-diagram">
<svg viewBox="0 0 760 340" xmlns="http://www.w3.org/2000/svg" role="img" aria-labelledby="arch-title">
  <title id="arch-title">Internal structure of the mcp-hub process</title>
  <defs>
    <marker id="arrow-arch" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" />
    </marker>
  </defs>

  <rect class="node" x="10" y="132" width="118" height="60" rx="10" />
  <text x="69" y="158" text-anchor="middle" class="label-title">Express app</text>
  <text x="69" y="176" text-anchor="middle" class="label-muted">trust proxy</text>

  <rect class="node-accent" x="164" y="18" width="212" height="304" rx="12" />
  <text x="270" y="42" text-anchor="middle" class="label-title">request pipeline</text>

  <rect class="node" x="180" y="56" width="180" height="34" rx="7" />
  <text x="270" y="78" text-anchor="middle" class="label-mono">early rate limit</text>
  <rect class="node" x="180" y="100" width="180" height="34" rx="7" />
  <text x="270" y="122" text-anchor="middle" class="label-mono">bearer verify</text>
  <rect class="node" x="180" y="144" width="180" height="34" rx="7" />
  <text x="270" y="166" text-anchor="middle" class="label-mono">resource check</text>
  <rect class="node" x="180" y="188" width="180" height="34" rx="7" />
  <text x="270" y="210" text-anchor="middle" class="label-mono">per-client gate</text>
  <rect class="node" x="180" y="232" width="180" height="34" rx="7" />
  <text x="270" y="254" text-anchor="middle" class="label-mono">parse body ≤ 1 MB</text>
  <rect class="node" x="180" y="276" width="180" height="34" rx="7" />
  <text x="270" y="298" text-anchor="middle" class="label-mono">route</text>

  <rect class="node" x="412" y="40" width="150" height="56" rx="10" />
  <text x="487" y="64" text-anchor="middle" class="label-title">OAuth 2.1 AS</text>
  <text x="487" y="82" text-anchor="middle" class="label-muted">CIMD · DCR · PKCE · consent</text>

  <rect class="node" x="412" y="122" width="150" height="56" rx="10" />
  <text x="487" y="146" text-anchor="middle" class="label-title">/hub server</text>
  <text x="487" y="164" text-anchor="middle" class="label-muted">6 meta-tools</text>

  <rect class="node" x="412" y="204" width="150" height="56" rx="10" />
  <text x="487" y="228" text-anchor="middle" class="label-title">proxy server</text>
  <text x="487" y="246" text-anchor="middle" class="label-muted">built per request</text>

  <rect class="node" x="412" y="286" width="150" height="42" rx="10" />
  <text x="487" y="313" text-anchor="middle" class="label-title">supervisor</text>

  <rect class="node" x="612" y="122" width="136" height="42" rx="9" />
  <text x="680" y="148" text-anchor="middle" class="label-mono">stdio child</text>
  <rect class="node" x="612" y="176" width="136" height="42" rx="9" />
  <text x="680" y="202" text-anchor="middle" class="label-mono">stdio child</text>
  <rect class="node" x="612" y="230" width="136" height="42" rx="9" />
  <text x="680" y="256" text-anchor="middle" class="label-mono">remote upstream</text>
  <rect class="node" x="612" y="284" width="136" height="42" rx="9" />
  <text x="680" y="310" text-anchor="middle" class="label-mono">sandbox</text>

  <path class="edge-accent" d="M128 162 L160 162" marker-end="url(#arrow-arch)" />
  <path class="edge" d="M376 68 L408 68" marker-end="url(#arrow-arch)" />
  <path class="edge" d="M360 293 C 386 293, 386 150, 408 150" marker-end="url(#arrow-arch)" />
  <path class="edge" d="M360 293 C 386 293, 386 232, 408 232" marker-end="url(#arrow-arch)" />
  <path class="edge edge-dashed" d="M562 150 L608 143" marker-end="url(#arrow-arch)" />
  <path class="edge edge-dashed" d="M562 232 L608 197" marker-end="url(#arrow-arch)" />
  <path class="edge" d="M562 307 C 590 307, 592 251, 608 251" marker-end="url(#arrow-arch)" />
  <path class="edge" d="M562 313 L608 305" marker-end="url(#arrow-arch)" />
</svg>
<figcaption>The supervisor owns the connections; the OAuth server, the hub server and the per-request proxies all borrow them.</figcaption>
</figure>

**The Express app** sets `trust proxy` from `TRUSTED_PROXIES`, mounts `/livez`
unauthenticated, mounts the auth router, and then registers two routes per
configured server plus `/hub`.

**The OAuth authorization server** is [`oidc-provider`](https://github.com/panva/node-oidc-provider),
mounted on the hub's own paths and backed by the same JSON file everything else
uses. What is not the library's: password login and per-client approval are the
hub's pages, metadata documents are resolved by the hub's address-pinned client
rather than the library's fetcher, and RFC 7592 registration management stays on
the hub's stricter handlers. Access tokens are opaque, which is what makes a
revocation take effect immediately.

**The supervisor** owns one long-lived MCP client per configured server and
keeps it alive. What sits under that client is the only thing that differs
between the four kinds: a child process (`stdio`), an HTTP/SSE client
(`remote`), a container's attached stdin/stdout (`docker`) or a Unix/TCP socket
(`socket`). The last two carry the stdio framing over a byte stream, which is
what lets an untrusted server live in [its own container](/guide/sandboxing)
without an HTTP listener. Everything above the transport — ping, backoff, hot
reload, the proxy layer, `/hub`, `/health` — treats them identically.

**The proxy layer** builds a throwaway MCP `Server` per HTTP request that
forwards requests verbatim to the supervisor's client.

### Tool results with images or other binary content

A forwarded `tools/call` result keeps its original MCP `content` blocks,
including native `image` blocks (`data` plus `mimeType`). The optional artifact
fallback is additive: it stores binary blocks and appends a signed URL as a
compatibility path, but does not replace the original image block.

That guarantee ends at the MCP response boundary. The hub can preserve and
transmit the protocol content; it cannot force a downstream host or chat UI to
render an image inline in the user's conversation. Inline presentation is a
client/host responsibility. A UI that supports the image block can render it;
otherwise the caller must surface the returned image through that host's own
media/attachment mechanism. A signed artifact URL is a fallback, not proof that
the image is embedded in the conversation.

## Request pipeline

The order of the middleware is deliberate:

1. **Bearer verification** — two shapes: an opaque OAuth access token, looked
   up in the store so a withdrawn one stops working at once, or an
   admin-minted API token, which is an EdDSA JWT with a pinned algorithm.
   There is no per-IP rate limit on the MCP routes; that budget guards the
   OAuth endpoints, where a caller has no token yet.
2. **Resource check** — the token's audience must match this endpoint;
   `/health` shares the `/hub` resource.
3. **Body parsing** — capped at `MCP_BODY_LIMIT`, and only now, so an
   unauthenticated request never allocates a megabyte.
4. **Per-client gate** — requests per minute, in-flight concurrency and open
   streams, keyed by OAuth client rather than IP. After the parse, because a
   `subscriptions/listen` POST belongs to the stream budget and only the parsed
   body says which kind of POST this is.
5. **Routing** — to `/hub`, to one server's proxy, or 404.

An unauthenticated request costs one token lookup and nothing more: no bcrypt,
no allocation proportional to the body.

## Stateless transport

Each MCP request gets a fresh `Server` and a `StreamableHTTPServerTransport`
with `sessionIdGenerator: undefined` — no session ID, no server-side session
table. When the HTTP response closes, both are closed and forgotten.

One object outlives the request: the handler serving `2026-07-28`, because it
owns any open [`subscriptions/listen`](/guide/subscriptions) stream. That is not
a session table — it holds no record of who you are, only the sockets currently
open — and when a socket closes its subscription goes with it.

The reason is concrete: claude.ai reconnects roughly every five minutes and
does **not** send a session `DELETE` first. Any per-session state would
accumulate one entry per reconnect, forever, and take processes or memory with
it. Statelessness makes that impossible by construction.

The cost lands on one era only, and it is worth being precise about which.

On **`2025-11-25`** server-initiated messages have nowhere to go. `listChanged`
notifications, resource subscriptions and sampling are not delivered — and,
since they cannot be, they are not advertised either. Request/response traffic —
tools, resources, prompts, completions — is forwarded in full, and the proxy
advertises only the capabilities its child actually declared.

On **`2026-07-28`** the same statelessness is the reason a thing works rather
than the reason it does not. That revision removed the server→client request
channel outright: a server that needs input answers `input_required`, the call
ends, and the client retries carrying the answer. There is nothing to hold
between the two legs, which is precisely what this transport is good at — so
[elicitation travels end to end](/guide/elicitation), through `/hub` and
`/<name>/mcp` alike. What is still missing on both eras is the push traffic:
`listChanged` and `subscriptions/listen` to a child. The full split is the
[capability matrix](/reference/standards#what-is-carried-per-revision).

Cancellation follows the same split. A `2026-07-28` client gives up by closing
the request's stream, which the hub sees and passes on to the child. A
`2025-11-25` client sends `notifications/cancelled` on a fresh POST, to an
instance that never saw the call — over HTTP such a call is cancelled only when
its connection drops. Progress travels back on both eras; a 2025 request that
asks for it is answered as a stream.

### Why a 2025 client is not bridged to a modern child

A child on `2026-07-28` can raise a question that a `2025-11-25` client, over
HTTP, has no way to receive: this transport builds one `Server` per request, so
it never saw an `initialize` and holds no client capabilities to route an
answer back to. Bridging it anyway would need a pending registry, a JSON-RPC id
translation, and — because a 2025 elicitation carries no field naming the call
that triggered it — a lock serialising every tool call per child across all
clients. A gateway that makes itself a bottleneck, with a five-minute hang as
its failure mode.

So the hub does not announce the capability to the child, and the child takes
its own fallback. Same rule as `listChanged` above: say only what can be
delivered. Over stdio the question does not arise — `mcp-hub-stdio` is spawned
per client session, so both eras reach a person.

## Supervisor lifecycle

<figure class="hub-diagram">
<svg viewBox="0 0 760 360" xmlns="http://www.w3.org/2000/svg" role="img" aria-labelledby="life-title">
  <title id="life-title">Supervisor state machine: starting, up, down, backoff, plus sleeping for idle on-demand servers and unauthorized for an upstream awaiting a login</title>
  <defs>
    <marker id="arrow-life" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" />
    </marker>
  </defs>

  <rect class="node" x="24" y="90" width="130" height="52" rx="10" />
  <text x="89" y="114" text-anchor="middle" class="label-title">starting</text>
  <text x="89" y="131" text-anchor="middle" class="label-muted">path answers 503</text>

  <rect class="node-accent" x="238" y="90" width="130" height="52" rx="10" />
  <text x="303" y="114" text-anchor="middle" class="label-title">up</text>
  <text x="303" y="131" text-anchor="middle" class="label-muted">ping every 60 s</text>

  <rect class="node" x="452" y="90" width="130" height="52" rx="10" />
  <text x="517" y="114" text-anchor="middle" class="label-title">down</text>
  <text x="517" y="131" text-anchor="middle" class="label-muted">exit or ping timeout</text>

  <rect class="node" x="640" y="90" width="104" height="52" rx="10" />
  <text x="692" y="114" text-anchor="middle" class="label-title">backoff</text>
  <text x="692" y="131" text-anchor="middle" class="label-muted">1 s → 5 min</text>

  <path class="edge-accent" d="M154 116 L234 116" marker-end="url(#arrow-life)" />
  <text x="194" y="106" text-anchor="middle" class="label-muted">connected</text>
  <path class="edge" d="M368 116 L448 116" marker-end="url(#arrow-life)" />
  <path class="edge" d="M582 116 L636 116" marker-end="url(#arrow-life)" />

  <path class="edge" d="M692 90 C 692 40, 400 34, 89 34 L89 86" marker-end="url(#arrow-life)" />
  <text x="392" y="26" text-anchor="middle" class="label-muted">restart after the delay, doubling each time</text>

  <path class="edge edge-dashed" d="M330 142 C 340 180, 560 186, 692 168 L692 146" marker-end="url(#arrow-life)" />
  <text x="516" y="200" text-anchor="middle" class="label-muted">5 minutes of uptime resets the delay to 1 s</text>

  <rect class="node" x="238" y="245" width="130" height="52" rx="10" />
  <text x="303" y="269" text-anchor="middle" class="label-title">sleeping</text>
  <text x="303" y="286" text-anchor="middle" class="label-muted">answers from cache</text>

  <rect class="node" x="452" y="245" width="160" height="52" rx="10" />
  <text x="532" y="269" text-anchor="middle" class="label-title">unauthorized</text>
  <text x="532" y="286" text-anchor="middle" class="label-muted">upstream wants a login</text>

  <path class="edge" d="M272 142 L272 241" marker-end="url(#arrow-life)" />
  <text x="228" y="196" text-anchor="end" class="label-muted">idle</text>
  <path class="edge" d="M336 241 L336 146" marker-end="url(#arrow-life)" />
  <text x="352" y="196" text-anchor="start" class="label-muted">on use</text>

  <path class="edge" d="M517 142 L517 241" marker-end="url(#arrow-life)" />
  <text x="533" y="196" text-anchor="start" class="label-muted">no usable token</text>

  <path class="edge" d="M532 297 C 532 330, 400 336, 89 336 L89 146" marker-end="url(#arrow-life)" />
  <text x="300" y="352" text-anchor="middle" class="label-muted">after mcp-hub-admin upstream login</text>
</svg>
<figcaption>The backoff never gives up — a server whose dependency is down recovers on its own once the dependency returns. The two states below it are the ones a restart cannot reach: an idle on-demand server rests until it is used, and an upstream whose OAuth token is missing or refused waits for a person.</figcaption>
</figure>

The numbers, and the environment variable that moves each one (they exist for
tests that cannot wait a minute; a deployment has no reason to touch most of
them, except `MCP_PING_INTERVAL_MS=0` to turn the keepalive probe off):

| | | |
|---|---|---|
| Ping interval | 60 s | `MCP_PING_INTERVAL_MS` |
| Ping timeout | 30 s | `MCP_PING_TIMEOUT_MS` |
| Initial backoff | 1 s | `MCP_BACKOFF_INITIAL_MS` |
| Maximum backoff | 5 min | `MCP_BACKOFF_MAX_MS` |
| Backoff reset | after 5 min of uptime | `MCP_BACKOFF_RESET_AFTER_MS` |

A ping that times out or fails at the transport is treated as death: the
client is closed, which triggers the same restart path an exit would. A
JSON-RPC error reply is not: the peer answered, so it is left `up` and asked
again at the next interval. That includes `-32601 Method not found` from a
server that does not implement `ping`; asking again is what notices the day
the answers stop. The exception is a lost session, `-32000` or `-32001` (which
SDK servers send even at HTTP 200): only a new session gets the child working
again, so it restarts. There is no separate "unhealthy but running" state to
reason about.

While a server is not `up`, its path answers a JSON-RPC error with HTTP `503`
naming the state. A client gets a clear failure instead of a hanging request.

## Configuration hot reload

The config file is watched two ways: `fs.watch` on the parent directory, and
`fs.watchFile` polling the file itself every 3 seconds. Both funnel into a
300 ms debounce.

The directory watch is what makes the recommended directory mount
(`./config:/config:ro`) catch every kind of edit, including editors that save
via rename. The poller is not belt-and-braces either: with a single-file bind
mount — `-v ./mcp.json:/config/mcp.json` — an edit on the host produces no
inotify event inside the container, so only polling sees in-place changes. And
a *rename*-style save under a single-file mount is invisible to both — the
mount binds one inode, and the new file is a new inode. That setup logs a
startup warning.

On a change the new file is parsed and diffed against the running
configuration. Added servers start, removed servers stop, changed servers
restart, untouched servers keep their connections. A file that fails to parse
is logged and ignored — the previous configuration stays live.

## The `/hub` aggregate

Registering nine connectors puts nine servers' worth of tool schemas into the
model's context before a question is asked. `/hub` inverts that: one connector,
six meta-tools, and schemas fetched only when needed.

<figure class="hub-diagram">
<svg viewBox="0 0 760 210" xmlns="http://www.w3.org/2000/svg" role="img" aria-labelledby="hub-title">
  <title id="hub-title">Context cost of N connectors versus the hub aggregate</title>

  <text x="16" y="26" class="label-title">N direct connectors</text>
  <rect class="node" x="16" y="40" width="330" height="26" rx="5" />
  <rect class="node" x="16" y="72" width="330" height="26" rx="5" />
  <rect class="node" x="16" y="104" width="330" height="26" rx="5" />
  <rect class="node" x="16" y="136" width="330" height="26" rx="5" />
  <text x="181" y="58" text-anchor="middle" class="label-muted">server A — every tool schema</text>
  <text x="181" y="90" text-anchor="middle" class="label-muted">server B — every tool schema</text>
  <text x="181" y="122" text-anchor="middle" class="label-muted">server C — every tool schema</text>
  <text x="181" y="154" text-anchor="middle" class="label-muted">…</text>
  <text x="181" y="184" text-anchor="middle" class="label-muted">N × tools, loaded up front</text>

  <line class="edge edge-dashed" x1="392" y1="14" x2="392" y2="196" />

  <text x="430" y="26" class="label-title">One /hub connector</text>
  <rect class="node-accent" x="430" y="40" width="314" height="26" rx="5" />
  <text x="587" y="58" text-anchor="middle" class="label-mono">list_servers</text>
  <rect class="node-accent" x="430" y="72" width="314" height="26" rx="5" />
  <text x="587" y="90" text-anchor="middle" class="label-mono">list_tools</text>
  <rect class="node-accent" x="430" y="104" width="314" height="26" rx="5" />
  <text x="587" y="122" text-anchor="middle" class="label-mono">get_tool_schema</text>
  <rect class="node-accent" x="430" y="136" width="314" height="26" rx="5" />
  <text x="587" y="154" text-anchor="middle" class="label-mono">call_tool</text>
  <text x="587" y="184" text-anchor="middle" class="label-muted">4 schemas; the rest fetched on demand</text>
</svg>
<figcaption>The trade is one extra round trip before an unfamiliar tool call, in exchange for a context that does not scale with the number of servers.</figcaption>
</figure>

The hub keeps a per-server tool cache, refreshed when a child sends
`tools/list_changed`, so `list_tools` answers without a round trip to the
child. `call_tool` forwards with a five-minute deadline that is absolute by
default — a progress notification extends it only with
`MCP_RESET_TIMEOUT_ON_PROGRESS=true`, and then `MCP_MAX_CALL_MS` still bounds
the call. A call that runs out, or that its client cancels, is cancelled at the
child too.

Servers marked `"hub": false` are invisible here: `list_servers` omits them and
`call_tool` refuses them. Their own paths are unaffected.

See the [meta-tool reference](/reference/hub-tools) for the exact schemas.

## State on disk

`/data` holds everything that must survive a restart:

| File | Contents |
|---|---|
| `jwt-key.pem` | the Ed25519 signing key, generated on first boot |
| `state.json` | registered OAuth clients, approvals, refresh-token families, revocation markers |
| `mcp-hub.log` | only if `LOG_FILE` points there |

There is no database and no migration step — deliberately: staying light
enough for a single-board computer like a Raspberry Pi is a project goal, and
a database would be the first thing to outgrow one. A corrupt `state.json` is
moved aside as `state.json.corrupt-<timestamp>` and the hub boots with empty state
rather than crash-looping — connectors then have to authorize again, which is
recoverable, unlike a hub that will not start.

Losing `/data` invalidates every connector authorization. Treat both files as
secrets: anyone holding `jwt-key.pem` can mint access tokens.
