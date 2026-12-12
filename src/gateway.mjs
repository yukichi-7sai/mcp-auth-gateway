import { createServer } from 'node:http';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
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
  if (r.active >= r.limits.maxConcurrent || !r.admit()) return resultError('Busy; try again later');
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

async function serveMcp(req, res, { r, key }, oauth, forward) {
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

  const mcp = new Server({ name: 'mcp-auth-gateway-' + r.id, version: '0.1.0' }, { capabilities: { tools: {} } });
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  mcp.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [...r.tools.values()].map(tool => tool.published) }));
  mcp.setRequestHandler(CallToolRequestSchema, ({ params }) => callTool(r, params, forward));
  res.once('close', () => void mcp.close().catch(() => {}));
  await mcp.connect(transport);
  await transport.handleRequest(req, res, data);
}

export function buildGateway(config, { forward = mcpForward, db } = {}) {
  const { origin, local } = gatewayOrigin(config);
  const resources = readServices(config, origin, local);
  const oauth = buildOAuth(config, { db, resources, origin, local });
  const routes = new Map();
  const metadata = new Map();
  for (const r of resources.values()) {
    const { requestsPerMinute, callsPerMinute, minIntervalMs } = r.limits;
    r.challenges = perMinute(requestsPerMinute);
    r.requests = perMinute(requestsPerMinute);
    r.admit = perMinute(callsPerMinute, minIntervalMs);
    r.active = 0;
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
    if (route) return serveMcp(req, res, route, oauth, forward);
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

  return createServer(options, (req, res) => {
    handle(req, res).catch(error => {
      if (res.headersSent) return res.end();
      req.resume();
      if (error.status === 429) res.setHeader('Retry-After', '60');
      send(res, error.status ?? 500, { error: error.status && error.status < 500 ? error.message : 'Request failed' });
    });
  });
}

async function mcpForward(entry, name, args) {
  const client = new Client({ name: 'mcp-auth-gateway', version: '0.1.0' });
  const signal = AbortSignal.timeout(5000);
  let cleanupSignal;
  const transport = new StreamableHTTPClientTransport(new URL(entry.upstream), {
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
    return await client.callTool({ name, arguments: args }, undefined, { signal, timeout: 5000 });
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
