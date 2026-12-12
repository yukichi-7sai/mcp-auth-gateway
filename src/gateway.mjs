import { createServer } from 'node:http';
import { Client, SERVER_INFO_META_KEY, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { toNodeHandler } from '@modelcontextprotocol/node';
import { createMcpHandler, isLegacyRequest, Server, WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/server';
import { MAX_BODY, checkRate, fail, perMinute, readBody, same, send, sha } from './http.mjs';
import { buildOAuth } from './oauth.mjs';
import { gatewayOrigin, readServices } from './services.mjs';

const resourcePrefix = '/.well-known/oauth-protected-resource';
const resultError = text => ({ isError: true, content: [{ type: 'text', text }] });

function challenge(req, res, r, key, status, invalid) {
  req.resume();
  checkRate(r.challenges);
  const params = key ? 'realm="mcp-api-key"' : 'resource_metadata="' + r.metadata + '", scope="' + r.scope + '"';
  const error = status === 403 ? 'insufficient_scope' : invalid ? 'invalid_token' : undefined;
  return send(res, status, { error: status === 403 ? 'insufficient_scope' : 'unauthorized' }, {
    'WWW-Authenticate': 'Bearer ' + params + (error ? ', error="' + error + '"' : '')
  });
}

async function callTool(r, params, forward) {
  const tool = r.tools.get(params.name);
  if (!tool) return resultError('Tool not allowed');
  const args = tool.argumentsFor(params.arguments ?? {});
  if (!args) return resultError('Invalid tool arguments');
  if (r.active >= (r.limits.maxConcurrent ?? Infinity) || !r.admit()) return resultError('Busy; try again later');
  r.active++;
  try {
    const data = await forward(r.entry, tool.upstreamTool, args);
    if (data.isError) return resultError('Upstream rejected the request');
    return tool.successResult ?? data;
  } catch {
    return resultError('Upstream request failed');
  } finally {
    r.active--;
  }
}

function toolEndpoint(r, forward) {
  // Share the policy, not protocol or caller state, across requests.
  function makeServer() {
    const mcp = new Server({ name: 'mcp-auth-gateway-' + r.id, version: '0.1.0' }, { capabilities: { tools: {} } });
    mcp.setRequestHandler('tools/list', async () => ({ tools: [...r.tools.values()].map(tool => tool.published) }));
    mcp.setRequestHandler('tools/call', ({ params }) => callTool(r, params, forward));
    return mcp;
  }

  const modern = createMcpHandler(makeServer, { legacy: 'reject', maxSubscriptions: 0 });
  const serve = toNodeHandler({
    async fetch(request, options) {
      if (!await isLegacyRequest(request, options.parsedBody)) return modern.fetch(request, options);

      // The SDK's default legacy fallback streams SSE. Preserve single JSON
      // replies on this endpoint, including for the older protocol revisions.
      const mcp = makeServer();
      const transport = new WebStandardStreamableHTTPServerTransport({
        sessionIdGenerator: undefined, enableJsonResponse: true
      });
      try {
        await mcp.connect(transport);
        return await transport.handleRequest(request, options);
      } finally {
        await mcp.close().catch(() => {});
      }
    }
  });
  return { serve, close: modern.close };
}

async function serveMcp(req, res, { r, key }, oauth) {
  const raw = req.headers.authorization?.match(/^Bearer ([A-Za-z0-9_.~+/=-]{1,1024})$/i)?.[1];
  if (!raw) return challenge(req, res, r, key, 401, false);
  if (key) {
    const digest = sha(raw).toString('hex');
    if (!r.keys.some(([, hash]) => same(digest, hash))) return challenge(req, res, r, key, 401, true);
  } else {
    const status = await oauth.authorize(raw, r);
    if (status !== 200) return challenge(req, res, r, key, status, true);
  }
  checkRate(r.requests);
  if (req.method !== 'POST') fail(405, 'Stateless MCP accepts POST');
  if (req.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json') {
    fail(415, 'Expected application/json');
  }
  const body = await readBody(req);
  let data;
  try { data = JSON.parse(body); } catch { fail(400, 'Invalid JSON'); }
  if (!data || typeof data !== 'object' || Array.isArray(data)) fail(400, 'Expected a single JSON-RPC message');

  await r.endpoint.serve(req, res, data);
}

export function buildGateway(config, { forward = mcpForward, db } = {}) {
  const { origin, local } = gatewayOrigin(config);
  const resources = readServices(config, origin, local);
  const oauth = buildOAuth(config, { db, resources, origin, local });
  const routes = new Map();
  const metadata = new Map();
  for (const r of resources.values()) {
    const { requestsPerMinute, callsPerMinute, minIntervalMs } = r.limits;
    // Disabling a post-authentication budget never disables the challenge budget.
    r.challenges = perMinute(requestsPerMinute ?? 240);
    r.requests = perMinute(requestsPerMinute);
    r.admit = perMinute(callsPerMinute, minIntervalMs);
    r.active = 0;
    r.endpoint = toolEndpoint(r, forward);
    if (r.oauth) {
      r.metadata = origin.origin + resourcePrefix + r.path;
      routes.set(r.path, { r, key: false });
      metadata.set(resourcePrefix + r.path, {
        resource: r.uri, authorization_servers: [origin.origin],
        scopes_supported: [r.scope], bearer_methods_supported: ['header']
      });
    }
    if (r.keys.length) routes.set(r.path + '-key', { r, key: true });
  }

  // Bound the number of buckets. Untrusted IP and forwarding headers never select a bucket.
  const discovery = perMinute(240);
  const authorize = perMinute(240);
  const tokens = perMinute(240);
  const approvals = perMinute(240);
  const other = perMinute(240);
  const options = { maxHeaderSize: 12 * 1024, requestTimeout: 15_000, headersTimeout: 10_000 };

  async function handle(req, res) {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    if (req.headers.host !== origin.host) fail(421, 'Incorrect host');
    if (!req.url?.startsWith('/') || req.url.startsWith('//')) fail(400, 'Invalid path');
    const path = new URL(req.url, origin).pathname;
    if (req.headers.origin && req.headers.origin !== origin.origin) fail(403, 'Origin not permitted');
    delete req.headers.forwarded;
    delete req.headers['x-forwarded-for'];
    req.headers['x-forwarded-host'] = origin.host;
    req.headers['x-forwarded-proto'] = origin.protocol.slice(0, -1);

    const route = routes.get(path);
    if (route) return serveMcp(req, res, route, oauth);
    if (!metadata.size) {
      checkRate(other);
      fail(404, 'Not found');
    }
    if (metadata.has(path) && req.method === 'GET') {
      checkRate(discovery);
      return send(res, 200, metadata.get(path));
    }
    if (path.startsWith('/approve/')) {
      checkRate(approvals);
      return oauth.approval(req, res, path);
    }
    if (oauth.discoveries.has(path) || path === '/jwks') checkRate(discovery);
    else if (path === '/token') checkRate(tokens);
    else if (path === '/auth' || (req.method === 'GET' && /^\/auth\/[A-Za-z0-9_-]{1,128}$/.test(path))) checkRate(authorize);
    else {
      checkRate(other);
      fail(404, 'Not found');
    }
    if (req.method === 'POST' && (!req.headers['content-length'] || Number(req.headers['content-length']) > MAX_BODY)) {
      fail(413, 'Invalid OAuth body size');
    }
    return oauth.callback(req, res);
  }

  const server = createServer(options, (req, res) => {
    handle(req, res).catch(error => {
      if (res.headersSent) return res.end();
      req.resume();
      if (error.status === 429) res.setHeader('Retry-After', '60');
      send(res, error.status ?? 500, { error: error.status && error.status < 500 ? error.message : 'Request failed' });
    });
  });
  server.once('close', () => {
    for (const r of resources.values()) void r.endpoint.close();
  });
  return server;
}

async function mcpForward(entry, name, args) {
  const client = new Client({ name: 'mcp-auth-gateway', version: '0.1.0' }, {
    versionNegotiation: { mode: 'auto' },
    inputRequired: { autoFulfill: false }
  });
  const signal = AbortSignal.timeout(5000);
  let cleanupSignal;
  const transport = new StreamableHTTPClientTransport(new URL(entry.upstream), {
    requestInit: { redirect: 'error' },
    fetch: (url, options) => {
      const deadline = options?.method === 'DELETE' && cleanupSignal ? cleanupSignal : signal;
      return fetch(url, {
        ...options, redirect: 'error',
        signal: options?.signal ? AbortSignal.any([deadline, options.signal]) : deadline
      });
    }
  });
  try {
    await client.connect(transport, { signal, timeout: 5000 });
    // Use the SDK's schema-checked one-shot method. callTool() can refresh
    // tools/list and replay a call on a modern header mismatch.
    const result = await client.request({ method: 'tools/call', params: { name, arguments: args } }, { signal, timeout: 5000 });
    // A 2026 result can carry its original server identity. The SDK stamps
    // this gateway's identity only when the field is absent.
    if (result._meta) delete result._meta[SERVER_INFO_META_KEY];
    return result;
  } finally {
    if (transport.sessionId) {
      // The call may already have exhausted its deadline. Allow a bounded
      // best-effort session shutdown without changing the tool result.
      cleanupSignal = AbortSignal.timeout(1000);
      await transport.terminateSession().catch(() => {});
    }
    await client.close().catch(() => {});
  }
}
