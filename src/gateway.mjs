import { createServer } from 'node:http';
import { toNodeHandler } from '@modelcontextprotocol/node';
import {
  createMcpHandler, isLegacyRequest, ProtocolError, ProtocolErrorCode, Server,
  WebStandardStreamableHTTPServerTransport
} from '@modelcontextprotocol/server';
import { MAX_BODY, checkRate, fail, perMinute, readBody, same, send, sha } from './http.mjs';
import { buildOAuth } from './oauth.mjs';
import { gatewayOrigin, readServices } from './services.mjs';
import { registerSkills, skillCapabilities, supportsSkills } from './skills.mjs';
import { listTools, mcpForward, privateCache, readUpstream } from './upstream.mjs';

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
  const all = r.entry.toolMode === 'all';
  if (!all && !tool) return resultError('Tool not allowed');
  const args = all ? (params.arguments ?? {}) : tool.argumentsFor(params.arguments ?? {});
  if (!args) return resultError('Invalid tool arguments');
  if (r.active >= (r.limits.maxConcurrent ?? Infinity) || !r.admit()) return resultError('Busy; try again later');
  r.active++;
  try {
    const name = tool?.upstreamTool ?? params.name;
    const data = forward ? await forward(r.entry, name, args) : await mcpForward(r, name, args);
    if (data.isError) return resultError('Upstream rejected the request');
    return tool?.successResult ?? data;
  } catch {
    return resultError('Upstream request failed');
  } finally {
    r.active--;
  }
}

function toolEndpoint(r, forward) {
  // Share the policy, not protocol or caller state, across requests.
  const all = r.entry.toolMode === 'all';
  async function makeServer(discovery) {
    // Probe optional capabilities only for authenticated discovery, never at
    // startup. Operations check them on their own fresh upstream connection.
    const available = discovery && (all || r.entry.skills)
      ? await readUpstream(r, client => ({
        tools: !!client.getServerCapabilities()?.tools, skills: supportsSkills(client)
      })) : undefined;
    const tools = !all || available?.tools !== false;
    const skills = r.entry.skills && available?.skills !== false;
    const capabilities = { ...(tools && { tools: {} }), ...(skills && skillCapabilities()) };
    const mcp = new Server({ name: 'mcp-auth-gateway-' + r.id, version: '0.1.0' }, { capabilities });
    if (tools) {
      mcp.setRequestHandler('tools/list', async ({ params }) => {
        if (params?.cursor !== undefined) throw new ProtocolError(ProtocolErrorCode.InvalidParams, 'Unexpected cursor');
        return {
          tools: all ? await readUpstream(r, listTools) : [...r.tools.values()].map(tool => tool.published),
          ...privateCache
        };
      });
      mcp.setRequestHandler('tools/call', ({ params }) => callTool(r, params, forward));
    }
    if (skills) registerSkills(mcp, r);
    return mcp;
  }

  const modern = createMcpHandler(({ requestInfo }) => makeServer(
    requestInfo.headers.get('mcp-method') === 'server/discover'
  ), { legacy: 'reject', maxSubscriptions: 0 });
  const serve = toNodeHandler({
    async fetch(request, options) {
      if (!await isLegacyRequest(request, options.parsedBody)) return modern.fetch(request, options);

      // The SDK's default legacy fallback streams SSE. Preserve single JSON
      // replies on this endpoint, including for the older protocol revisions.
      const mcp = await makeServer(options.parsedBody.method === 'initialize');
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

export function buildGateway(config, { forward, db } = {}) {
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
    if (path === '/register' && oauth.register) return oauth.register(req, res);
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
