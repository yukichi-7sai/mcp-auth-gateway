import test from 'node:test';
import Provider from 'oidc-provider';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, randomBytes, scryptSync } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { NodeStreamableHTTPServerTransport, toNodeHandler } from '@modelcontextprotocol/node';
import { createMcpHandler, McpServer, Server } from '@modelcontextprotocol/server';
import { SkillsClient } from '@modelcontextprotocol/client/ext/skills';
import { SkillsExtension, memorySkillFiles } from '@modelcontextprotocol/server/ext/skills';
import { buildGateway } from '../src/gateway.mjs';
import { localConfig } from '../scripts/setup.mjs';
import sample from '../examples/gateway.json' with { type: 'json' };
import standard from '../examples/speech.json' with { type: 'json' };
import owner from '../examples/speech-owner.json' with { type: 'json' };

const { jwks } = localConfig().config;

function tokenFile(t, token) {
  const dir = mkdtempSync(join(tmpdir(), 'mcp-upstream-'));
  t.after(() => rmSync(dir, { recursive: true }));
  const path = join(dir, 'token');
  writeFileSync(path, token + '\n', { mode: 0o600 });
  return path;
}

async function fixture(t, {
  forward, upstream, upstreamBearerTokenFile, libraryUpstream, speech, overrides,
  geminiRegistration, chatgptRegistration, claudeRegistration
} = {}) {
  const reserve=createServer();
  reserve.listen(0,'127.0.0.1');await once(reserve,'listening');
  const port=reserve.address().port;
  await new Promise(r=>reserve.close(r));
  const origin='http://127.0.0.1:'+port;
  const key=randomBytes(32).toString('base64url'), secret=randomBytes(32).toString('base64url');
  const password=randomBytes(20).toString('base64url'), salt=randomBytes(16);
  const seen=[];
  const config={
    origin,jwks,geminiRegistration,chatgptRegistration,claudeRegistration,cookieKey:randomBytes(32).toString('hex'),passwordHash:salt.toString('hex')+':'+scryptSync(password,salt,64).toString('hex'),
    services:{
      library: { ...sample.services.library, upstream: libraryUpstream ?? sample.services.library.upstream },
      speech: speech ?? {
        ...standard.services.speech,
        upstream: upstream ?? standard.services.speech.upstream,
        upstreamBearerTokenFile,
        auth: ['oauth', 'apiKey'],
        apiKeyHashes: { test: createHash('sha256').update(key).digest('hex') }
      },
      archive: { ...sample.services.library, scope: 'archive:read' }, ...overrides
    },
    oauthClients:[{id:'dev-client',secret,redirectUris:['http://127.0.0.1:40899/callback'],services:['speech', 'library']}]
  };
  const db=new DatabaseSync(':memory:');
  const relay = (upstream || libraryUpstream || overrides) ? undefined : forward ?? (async (_entry, name, args) => {
    seen.push({ name, args });
    return { content: [{ type: 'text', text: 'test result' }] };
  });
  let server;
  async function restart(settings = {}) {
    if (server?.listening) await new Promise(resolve => server.close(resolve));
    server = buildGateway({ ...config, ...settings }, { db, forward: relay });
    // Restart tests reuse the port; never reuse sockets from a closed listener.
    if (geminiRegistration || chatgptRegistration || claudeRegistration) server.maxRequestsPerSocket = 1;
    server.listen(port, '127.0.0.1');
    await once(server, 'listening');
  }
  await restart();
  t.after(async () => {
    if (server?.listening) await new Promise(resolve => server.close(resolve));
    db.close();
  });
  const mcp=(path,token,method,params)=>fetch(origin+path,{method:'POST',headers:{'Content-Type':'application/json',Accept:'application/json, text/event-stream',...(token?{Authorization:'Bearer '+token}:{})},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})});
  return {origin,key,secret,password,mcp,seen,db,restart};
}

test('fixed key is service-specific and only allowed tools and args are forwarded',async t=>{
  const {key,mcp,seen,origin}=await fixture(t);
  const path='/mcp/speech-key';
  assert.equal((await mcp(path,null,'tools/list')).status,401);
  assert.equal((await mcp(path,'wrong','tools/list')).status,401);
  assert.equal((await mcp('/mcp/speech',key,'tools/list')).status,401);
  assert.equal((await mcp('/mcp/archive-key',key,'tools/list')).status,404);
  assert.equal((await fetch(origin+'/not-published')).status,404);
  const listed=await (await mcp(path,key,'tools/list')).json();
  assert.deepEqual(listed.result.tools.map(x=>x.name),['appdock_speech_speak']);
  assert.equal(Object.hasOwn(listed.result.tools[0].inputSchema.properties, 'connectionName'), false);
  for(const [name,args] of [['find_books',{}],['appdock_speech_speak',{text:'ok',connectionName:'other'}],['appdock_speech_speak',{text:' '}]]){
    const r=await (await mcp(path,key,'tools/call',{name,arguments:args})).json();
    assert.equal(r.result.isError,true);
  }
  const text = '長'.repeat(401);
  const r=await (await mcp(path,key,'tools/call',{name:'appdock_speech_speak',arguments:{text}})).json();
  assert.equal(r.result.structuredContent.accepted,true);
  assert.deepEqual(seen,[{name:'appdock_speech_speak',args:{text,connectionName:'example-connection'}}]);
  const busy=await (await mcp(path,key,'tools/call',{name:'appdock_speech_speak',arguments:{text:'second'}})).json();
  assert.equal(busy.result.isError,true);
  assert.equal((await mcp(path,key,'tools/call',{name:'appdock_speech_speak',arguments:{text:'x'.repeat(18000)}})).status,413);
});

const redirect_uri = 'http://127.0.0.1:40899/callback';
const tokenForm = values => ({ method: 'POST', body: new URLSearchParams(values), redirect: 'manual' });

async function authorization(f, service = 'speech', scope = 'speech:send offline_access', registered) {
  const callbackUri = registered?.redirect_uris[0] ?? redirect_uri;
  const { origin, password } = f;
  const resource = origin + '/mcp/' + service;
  const meta = await (await fetch(origin + '/.well-known/oauth-authorization-server')).json();
  const verifier = randomBytes(32).toString('base64url');
  const query = {
    client_id: registered?.client_id ?? 'dev-client', redirect_uri: callbackUri, response_type: 'code',
    code_challenge: createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256', state: 'test-state', scope, resource
  };
  const cookies = new Map();
  async function request(url, opts = {}) {
    const target = new URL(url, origin);
    assert.equal(target.origin, origin);
    const cookie = [...cookies].map(([k, v]) => k + '=' + v).join('; ');
    const r = await fetch(target, { ...opts, redirect: 'manual', headers: { cookie, ...opts.headers } });
    for (const c of r.headers.getSetCookie()) {
      const pair = c.split(';')[0];
      const i = pair.indexOf('=');
      if (pair.slice(i + 1)) cookies.set(pair.slice(0, i), pair.slice(i + 1));
      else cookies.delete(pair.slice(0, i));
    }
    return r;
  }
  const begin = params => request(meta.authorization_endpoint + '?' + new URLSearchParams(params ?? query));
  const next = r => request(r.headers.get('location'));
  const form = values => ({ ...tokenForm(values), headers: { Origin: origin } });
  async function nonce(r) {
    assert.equal(r.status, 200);
    assert.equal(r.headers.get('referrer-policy'), 'strict-origin');
    const csp = r.headers.get('content-security-policy');
    assert.ok(csp.includes("form-action 'self';"));
    assert.match(csp, /frame-ancestors 'none'/);
    const value = (await r.text()).match(/name="nonce" value="([a-f0-9]+)"/)?.[1];
    assert.ok(value);
    return value;
  }
  async function resume(r) {
    assert.equal(r.status, 200);
    assert.equal(r.headers.has('location'), false);
    assert.equal(r.headers.get('cache-control'), 'no-store');
    assert.equal(r.headers.get('referrer-policy'), 'no-referrer');
    assert.match(r.headers.get('content-type'), /^text\/html/);
    assert.equal(r.headers.get('content-security-policy'),
      "default-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'");
    const html = await r.text();
    const path = html.match(/<meta http-equiv="refresh" content="0;url=(\/auth\/[A-Za-z0-9_-]{1,128})">/)?.[1];
    assert.ok(path);
    assert.equal(path, new URL(r.url).pathname.replace('/approve/', '/auth/'));
    assert.ok(html.includes('<a href="' + path + '">'));
    assert.doesNotMatch(html, /<script|<form|code=|state=|https?:/i);
    assert.ok(!html.includes(password) && !html.includes(query.state));
    return request(path);
  }
  async function submitLogin() {
    const first = await begin();
    assert.match(first.headers.get('location') ?? '', /\/approve\//);
    const login = await next(first);
    const loginToken = await nonce(login);
    const bad = await request(login.url, form({ nonce: 'invalid', password, decision: 'login' }));
    assert.equal(bad.status, 403);
    return request(login.url, form({ nonce: loginToken, password, decision: 'login' }));
  }
  async function complete(decision = 'allow', checkConsent) {
    const consent = await next(await resume(await submitLogin()));
    if (checkConsent) checkConsent(await consent.clone().text());
    const result = await request(consent.url, form({ nonce: await nonce(consent), decision }));
    const callback = new URL((await resume(result)).headers.get('location'));
    assert.equal(callback.origin + callback.pathname, callbackUri);
    assert.equal(callback.searchParams.get('state'), query.state);
    assert.equal(callback.searchParams.get('iss'), meta.issuer);
    return callback.searchParams;
  }
  const exchange = (code, overrides) => {
    const credentials = { client_id: query.client_id, client_secret: registered?.client_secret ?? f.secret };
    const basic = registered?.token_endpoint_auth_method === 'client_secret_basic';
    const opts = tokenForm({
      grant_type: 'authorization_code', code, redirect_uri: callbackUri, code_verifier: verifier, resource,
      ...(!basic && credentials), ...overrides
    });
    if (basic) opts.headers = {
      Authorization: 'Basic ' + Buffer.from(credentials.client_id + ':' + credentials.client_secret).toString('base64')
    };
    return request(meta.token_endpoint, opts);
  };
  return { begin, submitLogin, complete, exchange, meta, query, resource };
}

test('pre-registered OAuth client with PKCE, owner login, explicit consent, access and refresh', async t => {
  const f = await fixture(t);
  const { origin, secret, mcp } = f;
  const { begin, complete, exchange, meta, query, resource } = await authorization(f);
  const challenge = await mcp('/mcp/speech', null, 'tools/list');
  assert.equal(challenge.status, 401);
  assert.match(challenge.headers.get('www-authenticate'), /resource_metadata/);
  const metadata = await (await fetch(origin + '/.well-known/oauth-protected-resource/mcp/speech')).json();
  assert.equal(metadata.resource, resource);
  assert.deepEqual(metadata.scopes_supported, ['speech:send']);
  const denied = await begin({ ...query, resource: origin + '/mcp/archive' });
  assert.equal(new URL(denied.headers.get('location')).searchParams.get('error'), 'invalid_target');
  const code = (await complete()).get('code');
  assert.ok(code);
  const tokens = await exchange(code);
  assert.equal(tokens.status, 200);
  const payload = await tokens.json();
  assert.ok(payload.access_token && payload.refresh_token);
  assert.equal((await mcp('/mcp/speech', payload.access_token, 'tools/list')).status, 200);
  assert.equal((await mcp('/mcp/archive', payload.access_token, 'tools/list')).status, 401);
  const refreshed = await fetch(meta.token_endpoint, tokenForm({
    grant_type: 'refresh_token', refresh_token: payload.refresh_token,
    resource, client_id: 'dev-client', client_secret: secret
  }));
  assert.equal(refreshed.status, 200);
  const afterRefresh = await refreshed.json();
  assert.notEqual(afterRefresh.access_token, payload.access_token);
  assert.notEqual(afterRefresh.refresh_token, payload.refresh_token);
  assert.equal((await mcp('/mcp/speech', afterRefresh.access_token, 'tools/list')).status, 200);
});

test('authorization bridge does not navigate if the provider returns a different resume URL', async t => {
  const f = await fixture(t);
  const original = Provider.prototype.interactionResult;
  for (const change of [url => url.replace(f.origin, 'https://gateway.example.org'),
    url => url + '?extra=1', url => url + '-different']) {
    const mock = t.mock.method(Provider.prototype, 'interactionResult', async function (...args) {
      return change(await original.apply(this, args));
    });
    const result = await (await authorization(f)).submitLogin();
    mock.mock.restore();
    assert.equal(result.status, 400);
    assert.equal(result.headers.has('location'), false);
    assert.deepEqual(await result.json(), { error: 'Invalid authorization resume URL' });
  }
});

test('owner denial returns access_denied and no code', async t => {
  const flow = await authorization(await fixture(t));
  const result = await flow.complete('deny');
  assert.equal(result.get('error'), 'access_denied');
  assert.equal(result.has('code'), false);
});

test('pre-registration, S256 and redirect binding are enforced', async t => {
  const f = await fixture(t);
  const { begin, query } = await authorization(f);
  const { code_challenge, code_challenge_method, ...noPkce } = query;
  for (const params of [noPkce, { ...query, code_challenge_method: 'plain' }]) {
    const response = await begin(params);
    const callback = new URL(response.headers.get('location'));
    assert.ok(callback.searchParams.get('error'));
    assert.equal(callback.searchParams.has('code'), false);
  }
  const wrong = await begin({ ...query, redirect_uri: redirect_uri + '/other' });
  assert.equal(wrong.status, 400);
  assert.equal(wrong.headers.get('location'), null);
  for (const change of [{ code_verifier: randomBytes(32).toString('base64url') }, { redirect_uri: redirect_uri + '/other' }]) {
    const flow = await authorization(f);
    const response = await flow.exchange((await flow.complete()).get('code'), change);
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, 'invalid_grant');
  }
});

test('a config-only tool gets an independent audience, a validated public schema and private fixed arguments', async t => {
  const f = await fixture(t);
  const flow = await authorization(f, 'library', 'library:read');
  const token = await flow.exchange((await flow.complete()).get('code'));
  assert.equal(token.status, 200);
  const { access_token } = await token.json();
  const path = '/mcp/library';
  const listed = await (await f.mcp(path, access_token, 'tools/list')).json();
  assert.deepEqual(listed.result.tools.map(t => t.name), ['find_books']);
  assert.equal(listed.result.tools[0].annotations.readOnlyHint, true);
  assert.equal(listed.result.tools[0].inputSchema.properties.limit.maximum, 10);
  assert.doesNotMatch(JSON.stringify(listed), /fixedArguments|collection|catalog_search/);
  assert.equal((await f.mcp('/mcp/speech', access_token, 'tools/list')).status, 401);
  const call = async args => (await (await f.mcp(path, access_token, 'tools/call', {
    name: 'find_books', arguments: args
  })).json()).result;
  for (const args of [{}, { title: ' ' }, { title: 'MCP', limit: 11 }, { title: 'MCP', collection: 'other' }]) {
    assert.equal((await call(args)).isError, true);
  }
  assert.equal((await call({ title: 'MCP', limit: 2 })).content[0].text, 'test result');
  assert.deepEqual(f.seen, [{ name: 'catalog_search', args: { title: 'MCP', limit: 2, collection: 'public' } }]);
});

async function speechFixture(t, { speech = owner.services.speech, forward } = {}) {
  const f = await fixture(t, { speech, forward });
  const flow = await authorization(f);
  const { access_token } = await (await flow.exchange((await flow.complete()).get('code'))).json();
  assert.ok(access_token);
  const request = async (method, params) => {
    const response = await f.mcp('/mcp/speech', access_token, method, params);
    assert.equal(response.status, 200);
    return (await response.json()).result;
  };
  const call = args => request('tools/call', { name: 'appdock_speech_speak', arguments: args });
  return { ...f, call, list: () => request('tools/list') };
}

test('owner speech accepts long text and optional destinations without enlarging the allowed input shape', async t => {
  const f = await speechFixture(t);
  assert.equal((await f.mcp('/mcp/speech-key', f.key, 'tools/list')).status, 404);
  const { tools: [{ inputSchema }] } = await f.list();
  assert.deepEqual(inputSchema.required, ['text']);
  assert.equal(inputSchema.properties.connectionName.type, 'string');
  assert.equal(inputSchema.properties.text.maxLength, undefined);
  for (const args of [{}, { text: ' ' }, { text: 'ok', connectionName: '' }, { text: 'ok', connectionName: 2 },
    { text: 'ok', connectionName: '  ' }, { text: 'ok', extra: true }]) {
    assert.equal((await f.call(args)).isError, true);
  }
  const first = { text: '長文'.repeat(500), connectionName: 'room-a' };
  const second = { text: 'second' };
  assert.equal((await f.call(first)).structuredContent.accepted, true);
  assert.equal((await f.call(second)).structuredContent.accepted, true);
  assert.deepEqual(f.seen.map(x => x.args), [first, second]);
});

test('owner speech forwards independent calls in parallel and permits immediate reuse', { timeout: 5000 }, async t => {
  const seen = [];
  const allStarted = Promise.withResolvers();
  const release = Promise.withResolvers();
  const f = await speechFixture(t, { forward: async (_entry, _tool, args) => {
    seen.push(args.connectionName);
    if (seen.length === 3) allStarted.resolve(true);
    await release.promise;
    return { content: [] };
  } });
  const targets = ['room-a', 'room-b', 'room-c'];
  const pending = targets.map(connectionName => f.call({ text: 'test', connectionName }));
  try {
    // All three must be forwarded before any of their responses is available.
    assert.equal(await Promise.race([allStarted.promise, ...pending]), true);
  } finally {
    release.resolve();
  }
  for (const reply of await Promise.all(pending)) assert.equal(reply.structuredContent.accepted, true);
  assert.deepEqual(seen.sort(), targets);
  for (let i = 0; i < 31; i++) assert.equal((await f.call({ text: 'test' })).structuredContent.accepted, true);
});

for (const override of [{ callsPerMinute: 1 }, { minIntervalMs: 10000 }]) {
  test('an explicit speech limit still applies: ' + Object.keys(override)[0], async t => {
    const speech = structuredClone(owner.services.speech);
    Object.assign(speech.limits, override);
    const f = await speechFixture(t, { speech });
    assert.equal((await f.call({ text: 'first' })).structuredContent.accepted, true);
    assert.equal((await f.call({ text: 'second' })).isError, true);
    assert.equal(f.seen.length, 1);
  });
}

test('an explicit concurrency limit applies only while a call is in flight', { timeout: 5000 }, async t => {
  const speech = structuredClone(owner.services.speech);
  speech.limits.maxConcurrent = 1;
  const started = Promise.withResolvers();
  const release = Promise.withResolvers();
  const f = await speechFixture(t, { speech, forward: async () => {
    started.resolve();
    await release.promise;
    return { content: [] };
  } });
  const first = f.call({ text: 'first' });
  try {
    await started.promise;
    assert.equal((await f.call({ text: 'second' })).isError, true);
  } finally {
    release.resolve();
  }
  assert.equal((await first).structuredContent.accepted, true);
  assert.equal((await f.call({ text: 'third' })).structuredContent.accepted, true);
});

test('startup rejects non-local upstreams and requires an object of tool definitions', () => {
  const speech = standard.services.speech;
  const build = changes => buildGateway({
    origin: 'http://127.0.0.1:18873',
    services: { speech: { ...speech, ...changes } }
  });
  assert.throws(() => build({ upstream: 'https://example.com/mcp' }), /loopback/);
  assert.throws(() => build({ tools: Object.keys(speech.tools) }), /tools must be an object keyed by tool name/);
});

async function mockUpstream(t, {
  stateful = false, cleanup, toolTimeout = false, modern = false, reply, factory, resourceReply, bearer
} = {}) {
  const seen = [], deletes = [], closed = [], requests = [];
  const sessionId = stateful ? randomBytes(16).toString('hex') : undefined;
  let session;
  function makeServer() {
    if (factory) return factory();
    const mcp = new Server({ name: 'mock-relay', version: '1.0.0' }, { capabilities: { tools: {} } });
    mcp.setRequestHandler('tools/call', async ({ params }) => {
      seen.push(params);
      if (toolTimeout) return new Promise(() => {});
      return { structuredContent: { accepted: true }, content: [{ type: 'text', text: 'mock result' }] };
    });
    return mcp;
  }
  const modernHandler = modern ? createMcpHandler(makeServer, { legacy: 'reject' }) : undefined;
  const serveModern = modernHandler && toNodeHandler(modernHandler);
  async function connect() {
    const mcp = makeServer();
    const transport = new NodeStreamableHTTPServerTransport({
      sessionIdGenerator: stateful ? () => sessionId : undefined,
      enableJsonResponse: true,
      onsessionclosed: id => { closed.push(id); }
    });
    await mcp.connect(transport);
    return { mcp, transport };
  }
  if (stateful) session = await connect();
  const mock = createServer((req, res) => void (async () => {
    let body;
    if (req.method === 'POST') {
      let text = '';
      for await (const part of req.setEncoding('utf8')) text += part;
      body = JSON.parse(text);
    }
    requests.push({ method: body?.method ?? req.method, path: req.url, headers: req.headers, body });
    if (bearer !== undefined && req.headers.authorization !== 'Bearer ' + bearer) {
      // Deliberately echo the synthetic header to check the gateway's error boundary.
      return res.writeHead(401, { 'WWW-Authenticate': 'Bearer realm="private-upstream"' }).end(req.headers.authorization);
    }
    if (reply && body?.method === 'tools/call' && req.url === '/mcp') return reply(res, body.id);
    if (resourceReply && body?.method === 'resources/read') return resourceReply(res, body);
    if (serveModern) return serveModern(req, res, body);
    if (req.method === 'DELETE') {
      deletes.push(req.headers['mcp-session-id']);
      if (cleanup === 'unsupported') { res.writeHead(405).end(); return; }
      if (cleanup === 'timeout') return;
    }
    const { mcp, transport } = session ?? await connect();
    if (!session) res.once('close', () => void mcp.close());
    await transport.handleRequest(req, res, body);
  })().catch(() => { res.statusCode = 500; res.end(); }));
  mock.listen(0, '127.0.0.1'); await once(mock, 'listening');
  t.after(async () => {
    await modernHandler?.close();
    await session?.mcp.close();
    await new Promise(resolve => {
      mock.close(resolve);
      mock.closeAllConnections();
    });
  });
  return { requests, seen, deletes, closed, sessionId, url: 'http://127.0.0.1:' + mock.address().port };
}

test('end-to-end gateway forwards speech to a separate mock MCP HTTP server',async t=>{
  const { seen, deletes, requests, url } = await mockUpstream(t);
  const f = await fixture(t, { upstream: url + '/mcp' });
  const r=await f.mcp('/mcp/speech-key',f.key,'tools/call',{name:'appdock_speech_speak',arguments:{text:'fixture message'}});
  const result=await r.json();
  assert.equal(result.result.structuredContent?.accepted,true,JSON.stringify(result));
  assert.deepEqual(seen,[{name:'appdock_speech_speak',arguments:{text:'fixture message',connectionName:'example-connection'}}]);
  assert.deepEqual(deletes, [], 'stateless upstreams receive no session cleanup request');
  assert.deepEqual(requests.filter(x => x.body).map(x => x.method),
    ['server/discover', 'initialize', 'notifications/initialized', 'tools/call']);
});

test('a private upstream Bearer covers legacy initialization, tool calls and session cleanup', async t => {
  const bearer = 'fixture-._~+/token==';
  const mock = await mockUpstream(t, { stateful: true, bearer });
  const f = await fixture(t, { upstream: mock.url + '/mcp', upstreamBearerTokenFile: tokenFile(t, bearer) });
  const params = { name: 'appdock_speech_speak', arguments: { text: 'test' } };
  assert.equal((await f.mcp('/mcp/speech-key', bearer, 'tools/call', params)).status, 401);
  assert.equal(mock.requests.length, 0);
  const response = await modernPost(f, 'tools/call', params, { Cookie: 'fixture=local' });
  assert.equal((await response.json()).result.structuredContent.accepted, true);
  assert.deepEqual(mock.closed, [mock.sessionId]);
  assert.deepEqual(mock.requests.filter(x => x.body).map(x => x.method),
    ['server/discover', 'initialize', 'notifications/initialized', 'tools/call']);
  for (const { headers, body } of mock.requests) {
    assert.equal(headers.authorization, 'Bearer ' + bearer);
    assert.equal(headers.cookie, undefined);
    assert.equal(JSON.stringify(body ?? {}).includes(bearer), false);
  }
});

test('a rejected upstream Bearer never falls back to caller credentials or exposes the challenge', async t => {
  const mock = await mockUpstream(t, { modern: true, bearer: 'expected' });
  const f = await fixture(t, { upstream: mock.url + '/mcp', upstreamBearerTokenFile: tokenFile(t, 'wrong') });
  const response = await modernPost(f, 'tools/call', { name: 'appdock_speech_speak', arguments: { text: 'test' } });
  assert.equal(response.headers.has('www-authenticate'), false);
  const { result } = await response.json();
  assert.equal(result.isError, true);
  assert.deepEqual(result.content, [{ type: 'text', text: 'Upstream request failed' }]);
  assert.deepEqual(mock.requests.map(x => x.headers.authorization), ['Bearer wrong']);
  assert.deepEqual(mock.seen, []);
});

test('parallel services sharing one upstream URL use separate Bearers', async t => {
  const mock = await mockUpstream(t, { modern: true });
  const upstream = mock.url + '/mcp';
  const library = { ...sample.services.library, upstream, upstreamBearerTokenFile: tokenFile(t, 'library-only') };
  const f = await fixture(t, { upstream, upstreamBearerTokenFile: tokenFile(t, 'speech-only'), overrides: { library } });
  const { client } = await authorizedClient(t, f, 'library', library);
  const [speech, books] = await Promise.all([
    modernPost(f, 'tools/call', { name: 'appdock_speech_speak', arguments: { text: 'test' } }),
    client.callTool({ name: 'find_books', arguments: { title: 'test' } })
  ]);
  assert.equal((await speech.json()).result.structuredContent.accepted, true);
  assert.equal(books.content[0].text, 'mock result');
  const calls = mock.requests.filter(x => x.method === 'tools/call');
  assert.deepEqual(Object.fromEntries(calls.map(x => [x.body.params.name, x.headers.authorization])), {
    appdock_speech_speak: 'Bearer speech-only', catalog_search: 'Bearer library-only'
  });
});

for (const cleanup of [undefined, 'unsupported', 'timeout']) {
  test('stateful upstream cleanup preserves the tool result: ' + (cleanup ?? 'accepted'), { timeout: 4000 }, async t => {
    const { seen, deletes, closed, sessionId, url } = await mockUpstream(t, { stateful: true, cleanup });
    const f = await fixture(t, { upstream: url + '/mcp' });
    const response = await f.mcp('/mcp/speech-key', f.key, 'tools/call',
      { name: 'appdock_speech_speak', arguments: { text: 'fixture message' } });
    const { result } = await response.json();
    assert.equal(result.structuredContent?.accepted, true);
    assert.equal(seen.length, 1);
    assert.deepEqual(deletes, [sessionId]);
    assert.deepEqual(closed, cleanup ? [] : [sessionId]);
  });
}

test('stateful upstream is cleaned up even after a tool timeout', { timeout: 12_000 }, async t => {
  const { seen, deletes, closed, sessionId, url } = await mockUpstream(t, { stateful: true, toolTimeout: true });
  const f = await fixture(t, { upstream: url + '/mcp' });
  const response = await f.mcp('/mcp/speech-key', f.key, 'tools/call',
    { name: 'appdock_speech_speak', arguments: { text: 'fixture message' } });
  const { result } = await response.json();
  assert.equal(result.isError, true);
  assert.equal(result.content[0].text, 'Upstream request failed');
  assert.equal(seen.length, 1);
  assert.deepEqual(deletes, [sessionId]);
  assert.deepEqual(closed, [sessionId]);
});

test('MCP SDK can initialize and call a new configured tool over HTTP through the gateway', async t => {
  const { seen, url } = await mockUpstream(t);
  const f = await fixture(t, { libraryUpstream: url + '/api/catalog/mcp' });
  const flow = await authorization(f, 'library', 'library:read');
  const token = await flow.exchange((await flow.complete()).get('code'));
  const { access_token } = await token.json();
  assert.ok(access_token);
  const client = new Client({ name: 'mock-client', version: '1.0.0' });
  const transport = new StreamableHTTPClientTransport(new URL(flow.resource), {
    requestInit: { headers: { Authorization: 'Bearer ' + access_token } }
  });
  try {
    await client.connect(transport);
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map(tool => tool.name), ['find_books']);
    const result = await client.callTool({ name: 'find_books', arguments: { title: 'MCP' } });
    assert.equal(result.content[0].text, 'mock result');
    assert.deepEqual(seen, [{ name: 'catalog_search', arguments: { title: 'MCP', collection: 'public' } }]);
  } finally {
    await client.close();
  }
});

const modernVersion = '2026-07-28';
const versionKey = 'io.modelcontextprotocol/protocolVersion';
const capabilitiesKey = 'io.modelcontextprotocol/clientCapabilities';
const clientInfoKey = 'io.modelcontextprotocol/clientInfo';
const serverInfoKey = 'io.modelcontextprotocol/serverInfo';

function modernPost(f, method, params = {}, overrides = {}) {
  return fetch(f.origin + '/mcp/speech-key', {
    method: 'POST',
    headers: {
      Authorization: 'Bearer ' + f.key, 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream',
      'MCP-Protocol-Version': modernVersion, 'Mcp-Method': method,
      ...(params.name ? { 'Mcp-Name': params.name } : {}), ...overrides
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 2, method, params: {
      ...params, _meta: { [versionKey]: modernVersion, [capabilitiesKey]: {},
        [clientInfoKey]: { name: 'fixture-client', version: '1.0.0' } }
    } })
  });
}

test('modern requests need no initialize; the same key, policy and body limits still apply', async t => {
  const f = await fixture(t);
  const name = 'appdock_speech_speak';
  const args = { name, arguments: { text: 'test' } };
  assert.equal((await modernPost(f, 'server/discover', {}, { Authorization: 'Bearer wrong' })).status, 401);
  const list = await modernPost(f, 'tools/list');
  assert.equal(list.status, 200);
  assert.equal(list.headers.has('mcp-session-id'), false);
  const listed = (await list.json()).result;
  assert.deepEqual(listed.tools.map(t => t.name), [name]);
  assert.equal(listed._meta[serverInfoKey].name, 'mcp-auth-gateway-speech');
  assert.equal((await modernPost(f, 'tools/call', args, { 'Mcp-Name': 'other' })).status, 400);
  assert.equal((await modernPost(f, 'tools/call', { name, arguments: { text: 'x'.repeat(18000) } })).status, 413);
  for (const invalid of [{ ...args, name: 'other' }, { name, arguments: { text: 'test', connectionName: 'other' } }]) {
    assert.equal((await (await modernPost(f, 'tools/call', invalid)).json()).result.isError, true);
  }
  assert.deepEqual(f.seen, []);
  const result = await (await modernPost(f, 'tools/call', args)).json();
  assert.equal(result.result.structuredContent.accepted, true);
  assert.deepEqual(f.seen, [{ name, args: { text: 'test', connectionName: 'example-connection' } }]);
  assert.equal((await (await modernPost(f, 'tools/call', args)).json()).result.isError, true);
});

test('pinned modern OAuth client reaches a modern upstream with a fresh envelope and no session', async t => {
  const { requests, seen, url } = await mockUpstream(t, { modern: true });
  const f = await fixture(t, { libraryUpstream: url + '/catalog' });
  const flow = await authorization(f, 'library', 'library:read');
  const token = await flow.exchange((await flow.complete()).get('code'));
  const { access_token } = await token.json();
  assert.ok(access_token);
  const client = new Client({ name: 'fixture-client', version: '1.0.0' }, {
    versionNegotiation: { mode: { pin: modernVersion } }
  });
  const transport = new StreamableHTTPClientTransport(new URL(flow.resource), {
    requestInit: { headers: { Authorization: 'Bearer ' + access_token, Cookie: 'fixture=local' } }
  });
  try {
    await client.connect(transport);
    assert.equal(client.getProtocolEra(), 'modern');
    assert.equal(transport.sessionId, undefined);
    assert.deepEqual((await client.listTools()).tools.map(t => t.name), ['find_books']);
    assert.deepEqual(requests, [], 'listing exposes only the configured tools, without contacting the upstream');
    const reply = await client.callTool({ name: 'find_books', arguments: { title: 'MCP' } });
    assert.equal(reply.content[0].text, 'mock result');
    assert.equal(reply._meta[serverInfoKey].name, 'mcp-auth-gateway-library');
    assert.equal(transport.sessionId, undefined);
  } finally {
    await client.close();
  }
  assert.deepEqual(requests.map(x => x.method), ['server/discover', 'tools/call']);
  for (const { method, headers, body, path } of requests) {
    assert.equal(path, '/catalog');
    assert.equal(headers['mcp-method'], method);
    assert.equal(headers['mcp-protocol-version'], modernVersion);
    assert.equal(body.params._meta[versionKey], modernVersion);
    assert.equal(body.params._meta[clientInfoKey].name, 'mcp-auth-gateway');
    assert.ok(body.params._meta[capabilitiesKey]);
    for (const field of ['mcp-session-id', 'authorization', 'cookie']) assert.equal(headers[field], undefined);
  }
  assert.equal(requests[1].headers['mcp-name'], 'catalog_search');
  assert.equal(seen.length, 1);
  assert.equal(seen[0].name, 'catalog_search');
  assert.deepEqual(seen[0].arguments, { title: 'MCP', collection: 'public' });
});

test('modern tools/call interoperates with a legacy session and terminates it exactly once', async t => {
  const { requests, seen, closed, deletes, sessionId, url } = await mockUpstream(t, { stateful: true });
  const f = await fixture(t, { upstream: url + '/mcp' });
  const response = await modernPost(f, 'tools/call', { name: 'appdock_speech_speak', arguments: { text: 'test' } });
  assert.equal(response.headers.has('mcp-session-id'), false);
  assert.equal((await response.json()).result.structuredContent.accepted, true);
  assert.equal(seen.length, 1);
  assert.equal(requests.find(x => x.method === 'tools/call').headers['mcp-session-id'], sessionId);
  assert.deepEqual(closed, [sessionId]);
  assert.deepEqual(deletes, [sessionId]);
});

for (const [label, reply] of [
  ['same-origin redirect', res => res.writeHead(307, { Location: '/moved' }).end()],
  ['MCP header mismatch', (res, id) => res.writeHead(400, { 'Content-Type': 'application/json' }).end(
    JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32020, message: 'Header mismatch' } }))],
  ['input_required', (res, id) => res.writeHead(200, { 'Content-Type': 'application/json' }).end(
    JSON.stringify({ jsonrpc: '2.0', id, result: { resultType: 'input_required', requestState: 'step-2' } }))]
]) {
  test('modern upstream receives no automatic replay after ' + label, async t => {
    const bearer = 'fixture-replay';
    const { requests, seen, url } = await mockUpstream(t, { modern: true, reply, bearer });
    const f = await fixture(t, { upstream: url + '/mcp', upstreamBearerTokenFile: tokenFile(t, bearer) });
    const response = await f.mcp('/mcp/speech-key', f.key, 'tools/call',
      { name: 'appdock_speech_speak', arguments: { text: 'test' } });
    assert.equal((await response.json()).result.isError, true);
    assert.deepEqual(requests.map(x => [x.path, x.method]), [['/mcp', 'server/discover'], ['/mcp', 'tools/call']]);
    assert.deepEqual(seen, []);
  });
}

// Two separate services deliberately share the same tool names and skill URIs.
async function catalogFixture(t, label, { modern = true, withSkills = true, ...opts } = {}) {
  const markdown = '---\nname: demo\ndescription: Example ' + label + '\n---\n本文 ' + label + '\r\n';
  const reference = '参照 ' + label + '\r\n';
  const binary = Uint8Array.of(0, label.charCodeAt(0), 255);
  const catalog = withSkills && await SkillsExtension.load(memorySkillFiles({
    'demo/SKILL.md': markdown, 'demo/references/guide.md': reference, 'demo/assets/blob.bin': binary,
    'other/SKILL.md': '---\nname: other\ndescription: Second page\n---\n'
  }), { strict: true, pageSize: 1, cacheHint: { cacheScope: 'public', ttlMs: 60_000 } });
  const tools = ['first', 'echo'].map(name => ({
    name, title: name + ' ' + label, description: 'Sample ' + label,
    inputSchema: { type: 'object', properties: { value: { type: 'string' } }, required: ['value'] },
    outputSchema: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] },
    annotations: { readOnlyHint: true }, _meta: { 'example.org/key': label }
  }));
  const factory = () => {
    const server = new McpServer({ name: 'mock-' + label, version: '1.0.0' }, { capabilities: { tools: {} } });
    if (catalog) catalog.attach(server);
    server.server.setRequestHandler('tools/list', async ({ params }) =>
      params?.cursor ? { tools: tools.slice(1) } : { tools: tools.slice(0, 1), nextCursor: 'page2' });
    server.server.setRequestHandler('tools/call', async ({ params }) => ({
      content: [{ type: 'text', text: label + ':' + params.arguments.value }], structuredContent: { id: label }
    }));
    return server;
  };
  const mock = await mockUpstream(t, { modern, factory, ...opts });
  const entry = { toolMode: 'all', skills: true, upstream: mock.url + '/mcp', scope: 'catalog:' + label };
  const count = method => mock.requests.filter(x => x.method === method).length;
  return { ...mock, label, markdown, reference, binary, entry, tools, count };
}

async function authorizedClient(t, f, service, entry, version = modernVersion) {
  const flow = await authorization(f, service, entry.scope);
  const result = await flow.complete('allow', text => {
    assert.equal(text.includes('今後追加されるものを含む'), entry.toolMode === 'all');
    assert.equal(text.includes('スキルとそのファイル'), entry.skills === true);
  });
  const token = (await (await flow.exchange(result.get('code'))).json()).access_token;
  assert.ok(token);
  const client = new Client({ name: 'reader', version: '1.0.0' }, { versionNegotiation: { mode: version === modernVersion ? { pin: version } : 'legacy' } });
  t.after(() => client.close());
  await client.connect(new StreamableHTTPClientTransport(new URL(flow.resource), {
    requestInit: { headers: { Authorization: 'Bearer ' + token, Cookie: 'fixture=local' } }
  }));
  assert.equal(client.getNegotiatedProtocolVersion(), version);
  return { client, token };
}

test('all tools and static Skills stay scoped across authenticated services with identical names and URIs', async t => {
  const bearer = randomBytes(32).toString('base64url');
  const a = await catalogFixture(t, 'A', { bearer }), b = await catalogFixture(t, 'B');
  a.entry.upstreamBearerTokenFile = tokenFile(t, bearer);
  const f = await fixture(t, { overrides: { speech: a.entry, library: b.entry } });
  assert.deepEqual([a.requests.length, b.requests.length], [0, 0]);
  const first = await authorizedClient(t, f, 'speech', a.entry);
  const second = await authorizedClient(t, f, 'library', b.entry);
  assert.equal(a.count('resources/read') + b.count('resources/read'), 0);
  let sharedUri;
  for (const [service, mock, current, other] of [['speech', a, first, second], ['library', b, second, first]]) {
    const { client } = current;
    const api = new SkillsClient(client);
    assert.equal(api.supported, true);
    assert.equal(api.directoryRead, false);
    assert.equal(client.getServerCapabilities().resources.subscribe, undefined);
    const before = mock.requests.length;
    for (const method of ['tools/list', 'tools/call', 'skills/list', 'skills/get', 'resources/read']) {
      assert.equal((await f.mcp('/mcp/' + service, other.token, method, {})).status, 401);
      assert.equal((await f.mcp('/mcp/' + service, null, method, {})).status, 401);
    }
    assert.equal(mock.requests.length, before);
    const catalog = await client.listTools();
    assert.deepEqual(catalog.tools, mock.tools);
    assert.equal(catalog.cacheScope, 'private');
    assert.equal(catalog._meta[serverInfoKey].name, 'mcp-auth-gateway-' + service);
    assert.equal(mock.count('tools/list'), 2);
    const called = await client.callTool({ name: 'echo', arguments: { value: '一' } });
    assert.equal(called.content[0].text, mock.label + ':一');
    assert.equal(called.structuredContent.id, mock.label);
    assert.equal(called._meta[serverInfoKey].name, 'mcp-auth-gateway-' + service);
    assert.equal((await client.callTool({ name: 'absent', arguments: { value: 'test' } })).isError, true);
    assert.equal((await client.callTool({ name: 'echo', arguments: { value: 2 } })).isError, true);
    assert.equal(mock.count('tools/call'), 1);
    const listing = await api.list();
    assert.equal(listing.cacheScope, 'private');
    assert.equal(listing.ttlMs, 0);
    assert.deepEqual(listing.skills.map(x => x.frontmatter.name).sort(), ['demo', 'other']);
    assert.equal(mock.count('skills/list'), 2);
    const demo = listing.skills.find(x => x.frontmatter.name === 'demo');
    sharedUri ??= demo.uri;
    assert.equal(demo.uri, sharedUri);
    assert.equal(demo.frontmatter.description, 'Example ' + mock.label);
    const fetched = await api.get(demo.uri);
    assert.equal(fetched.cacheScope, 'private');
    assert.deepEqual(fetched.skill, demo);
    assert.equal(mock.count('skills/get'), 1);
    assert.equal(mock.count('resources/read'), 0);
    for (const [ref, expected] of [[demo.uri, mock.markdown], ['references/guide.md', mock.reference], ['assets/blob.bin', mock.binary]]) {
      const file = await api.read(fetched.skill, ref);
      const bytes = Buffer.from(expected);
      assert.equal(file.verified, true);
      assert.deepEqual(Buffer.from(file.bytes), bytes);
      const manifest = demo.resources.find(item => item.uri === file.uri);
      assert.equal(manifest.digest, 'sha256:' + createHash('sha256').update(bytes).digest('hex'));
      assert.equal(manifest.size, bytes.byteLength);
    }
    assert.deepEqual((await client.listResources()).resources, []);
    assert.deepEqual((await client.listResourceTemplates()).resourceTemplates, []);
    await assert.rejects(() => api.get('skill://fixtures/missing/SKILL.md'), { code: -32602 });
    await assert.rejects(() => client.readResource({ uri: 'fixture://example/other.txt' }), { code: -32602, data: { uri: 'fixture://example/other.txt' } });
    assert.equal(mock.count('skills/get'), 1);
    assert.equal(mock.count('resources/read'), 3);
    assert.equal(mock.count('resources/list') + mock.count('resources/templates/list'), 0);
    for (const { path, headers } of mock.requests) {
      assert.equal(path, '/mcp');
      assert.equal(headers.authorization, mock === a ? 'Bearer ' + bearer : undefined);
      assert.equal(headers.cookie, undefined);
    }
  }
});

test('explicit all tools supports a legacy tools-only client; Skills require both opt-in and upstream support', async t => {
  const a = await catalogFixture(t, 'A', { modern: false });
  const b = await catalogFixture(t, 'B', { withSkills: false });
  const speech = { ...a.entry, skills: false };
  const f = await fixture(t, { overrides: { speech, library: b.entry } });
  const { client, token } = await authorizedClient(t, f, 'speech', speech, '2025-11-25');
  assert.equal(new SkillsClient(client).supported, false);
  assert.equal(client.getServerCapabilities().resources, undefined);
  assert.deepEqual((await client.listTools()).tools, a.tools);
  const result = await client.callTool({ name: 'echo', arguments: { value: 'old' } });
  assert.equal(result.content[0].text, 'A:old');
  assert.equal(a.count('tools/call'), 1);
  const before = a.requests.length;
  for (const [method, params] of [['skills/list', {}], ['resources/read', { uri: 'fixture://example/other.txt' }]]) {
    const response = await (await f.mcp('/mcp/speech', token, method, params)).json();
    assert.equal(response.error.code, -32601);
  }
  assert.equal(a.requests.length, before);
  const other = await authorizedClient(t, f, 'library', b.entry);
  assert.equal(new SkillsClient(other.client).supported, false);
  assert.equal(other.client.getServerCapabilities().resources, undefined);
  assert.equal((await other.client.listTools()).tools.length, 2);
});

test('an allowlist may independently opt into Skills; digest mismatches are not served', async t => {
  const a = await catalogFixture(t, 'A', { resourceReply: (res, body) => {
    res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({
      jsonrpc: '2.0', id: body.id,
      result: { ttlMs: 0, cacheScope: 'private', resultType: 'complete', contents: [{ uri: body.params.uri, text: '参照 B\r\n' }] }
    }));
  } });
  const library = { ...sample.services.library, skills: true, upstream: a.entry.upstream };
  const f = await fixture(t, { overrides: { library } });
  const { client } = await authorizedClient(t, f, 'library', library);
  assert.deepEqual((await client.listTools()).tools.map(x => x.name), ['find_books']);
  assert.equal(a.count('tools/list'), 0);
  const api = new SkillsClient(client);
  const { skills } = await api.list();
  const guide = skills.find(x => x.frontmatter.name === 'demo').resources.find(x => x.uri.endsWith('guide.md'));
  await assert.rejects(() => client.readResource({ uri: guide.uri }), { code: -32603 });
  assert.equal(a.count('resources/read'), 1);
});

test('legacy skill-aware reader uses the same private key route and verified catalog', async t => {
  const mock = await catalogFixture(t, 'L', { modern: false });
  const key = randomBytes(32).toString('base64url');
  const speech = { ...mock.entry, auth: ['oauth', 'apiKey'], apiKeyHashes: {
    test: createHash('sha256').update(key).digest('hex')
  } };
  const f = await fixture(t, { overrides: { speech } });
  const path = '/mcp/speech-key';
  assert.equal((await f.mcp(path, 'unregistered', 'skills/list')).status, 401);
  assert.equal(mock.requests.length, 0);
  const client = new Client({ name: 'legacy-reader', version: '1' }, { versionNegotiation: { mode: 'legacy' } });
  t.after(() => client.close());
  await client.connect(new StreamableHTTPClientTransport(new URL(f.origin + path), {
    requestInit: { headers: { Authorization: 'Bearer ' + key } }
  }));
  const api = new SkillsClient(client);
  assert.equal(api.supported, true);
  const demo = (await api.list()).skills.find(x => x.frontmatter.name === 'demo');
  const manifest = await api.get(demo.uri);
  assert.equal((await api.read(manifest.skill)).text, mock.markdown);
  assert.equal(mock.count('resources/read'), 1);
  assert.equal(mock.requests.some(x => x.headers.authorization), false);
});

test('dynamic skills without a static file list are not published or readable', async t => {
  const skill = { uri: 'skill://demo/SKILL.md', frontmatter: { name: 'demo', description: 'Example' }, resources: 'dynamic' };
  const catalog = new SkillsExtension({ strict: true, source: {
    list: async () => ({ skills: [skill] }), get: async () => skill, read: async () => ({ text: 'sample' })
  } });
  const mock = await mockUpstream(t, { modern: true, factory() {
    const mcp = new McpServer({ name: 'dynamic', version: '1.0.0' });
    catalog.attach(mcp);
    return mcp;
  } });
  const library = { ...sample.services.library, skills: true, upstream: mock.url + '/mcp' };
  const f = await fixture(t, { overrides: { library } });
  const { client } = await authorizedClient(t, f, 'library', library);
  const api = new SkillsClient(client);
  assert.deepEqual((await api.list()).skills, []);
  await assert.rejects(() => api.get(skill.uri), { code: -32602 });
  await assert.rejects(() => client.readResource({ uri: skill.uri }), { code: -32602 });
  assert.equal(mock.requests.filter(x => x.method === 'skills/get' || x.method === 'resources/read').length, 0);
});

test('all-tools sends a side-effecting request at most once and applies the configured call limit', async t => {
  const mock = await catalogFixture(t, 'A', {
    reply: (res, id) => res.writeHead(400, { 'Content-Type': 'application/json' }).end(
      JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32020, message: 'Header mismatch' } }))
  });
  const library = { ...mock.entry, limits: { callsPerMinute: 1 } };
  const f = await fixture(t, { overrides: { library } });
  const { client } = await authorizedClient(t, f, 'library', library);
  const params = { name: 'echo', arguments: { value: 'once' } };
  assert.equal((await client.callTool(params)).isError, true);
  assert.equal((await client.callTool(params)).isError, true);
  assert.equal(mock.count('tools/list'), 2);
  assert.equal(mock.count('tools/call'), 1);
});

// Callback URIs are compared as strings. No request ever leaves loopback.
const googleCallback = 'https://oauth-redirect.googleusercontent.com/r/example-client';
const geminiRegistration = { redirectUris: [googleCallback], services: ['library'] };
const registration = {
  client_name: 'Example client', redirect_uris: [googleCallback],
  token_endpoint_auth_method: 'client_secret_post', grant_types: ['authorization_code', 'refresh_token'],
  response_types: ['code'], scope: 'library:read offline_access'
};
const register = (f, body = registration, overrides) => fetch(f.origin + '/register', {
  method: 'POST', redirect: 'manual', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(body), ...overrides
});

test('Gemini DCR requires owner approval and PKCE before service-scoped tool access', async t => {
  const f = await fixture(t, { geminiRegistration });
  const meta = await (await fetch(f.origin + '/.well-known/oauth-authorization-server')).json();
  assert.equal(meta.registration_endpoint, f.origin + '/register');
  assert.deepEqual(meta.response_types_supported, ['code']);
  assert.deepEqual(meta.code_challenge_methods_supported, ['S256']);
  const created = await register(f);
  assert.equal(created.status, 201);
  assert.equal(created.headers.get('cache-control'), 'no-store');
  assert.equal(created.headers.get('pragma'), 'no-cache');
  const client = await created.json();
  assert.ok(client.client_id.startsWith('dcr_') && client.client_secret.length >= 32);
  assert.equal(client.client_secret_expires_at - client.client_id_issued_at, 30 * 86400);
  assert.deepEqual(client.redirect_uris, registration.redirect_uris);
  assert.equal(client.token_endpoint_auth_method, 'client_secret_post');
  for (const key of ['registration_access_token', 'registration_client_uri', 'access_token', 'refresh_token']) {
    assert.equal(Object.hasOwn(client, key), false);
  }
  const path = '/mcp/library';
  for (const bearer of [null, client.client_id, client.client_secret]) {
    assert.equal((await f.mcp(path, bearer, 'tools/list')).status, 401);
  }
  const flow = () => authorization(f, 'library', registration.scope, client);
  const { begin, query } = await flow();
  const { code_challenge, code_challenge_method, ...noPkce } = query;
  for (const params of [noPkce, { ...query, code_challenge_method: 'plain' },
    { ...query, resource: f.origin + '/mcp/speech' }, { ...query, scope: 'speech:send' }]) {
    const failed = await begin(params);
    const callback = new URL(failed.headers.get('location'));
    assert.equal(callback.origin + callback.pathname, googleCallback);
    assert.ok(callback.searchParams.has('error'));
    assert.equal(callback.searchParams.has('code'), false);
  }
  const invalid = await begin({ ...query, redirect_uri: googleCallback + '-other' });
  assert.equal(invalid.status, 400);
  assert.equal(invalid.headers.has('location'), false);
  const denied = await (await flow()).complete('deny');
  assert.equal(denied.get('error'), 'access_denied');
  assert.equal(denied.has('code'), false);
  assert.equal((await f.mcp(path, client.client_secret, 'tools/list')).status, 401);
  const consent = await flow();
  const code = (await consent.complete('allow', text => {
    assert.match(text, /自動登録.*申告名は未確認/);
    assert.ok(text.includes(googleCallback) && text.includes(client.client_id));
    assert.ok(text.includes('find_books') && !text.includes('appdock_speech_speak'));
    assert.ok(!text.includes(client.client_secret));
  })).get('code');
  const response = await consent.exchange(code);
  assert.equal(response.status, 200);
  const tokens = await response.json();
  assert.ok(tokens.access_token && tokens.refresh_token);
  const listed = await (await f.mcp(path, tokens.access_token, 'tools/list')).json();
  assert.deepEqual(listed.result.tools.map(x => x.name), ['find_books']);
  assert.equal((await f.mcp('/mcp/speech', tokens.access_token, 'tools/list')).status, 401);
  const refreshed = await fetch(meta.token_endpoint, tokenForm({
    grant_type: 'refresh_token', refresh_token: tokens.refresh_token, resource: consent.resource,
    client_id: client.client_id, client_secret: client.client_secret
  }));
  assert.equal(refreshed.status, 200);
  const next = await refreshed.json();
  assert.notEqual(next.refresh_token, tokens.refresh_token);
  assert.equal((await f.mcp(path, next.access_token, 'tools/list')).status, 200);
  const manual = await authorization(f);
  const manualCode = (await manual.complete('allow', text => {
    assert.match(text, /手動登録/);
    assert.ok(!text.includes('自動登録'));
  })).get('code');
  assert.equal((await manual.exchange(manualCode)).status, 200);
});

test('Gemini production bootstrap binds each client to its single callback and requires owner consent', async t => {
  const f = await fixture(t, { geminiRegistration: { googleProductionCallbacks: true, services: ['library'] } });
  const alternate = 'https://oauth-redirect.googleusercontent.com/a/another-client';
  const first = await register(f);
  assert.equal(first.status, 201);
  const client = await first.json();
  assert.deepEqual(client.redirect_uris, [googleCallback]);
  const second = await register(f, { ...registration, redirect_uris: [alternate] });
  assert.equal(second.status, 201);
  const other = await second.json();
  assert.deepEqual(other.redirect_uris, [alternate]);
  assert.notEqual(other.client_id, client.client_id);
  const flow = await authorization(f, 'library', registration.scope, client);
  const mismatch = await flow.begin({ ...flow.query, redirect_uri: alternate });
  assert.equal(mismatch.status, 400);
  assert.equal(mismatch.headers.has('location'), false);
  assert.equal((await f.mcp('/mcp/library', client.client_secret, 'tools/list')).status, 401);
  const code = (await flow.complete('allow', text => {
    assert.match(text, /自動登録.*申告名は未確認/);
    assert.ok(text.includes(googleCallback) && !text.includes(alternate));
  })).get('code');
  const tokens = await (await flow.exchange(code)).json();
  const check = async path => (await f.mcp('/mcp/' + path, tokens.access_token, 'tools/list')).status;
  assert.equal(await check('library'), 200);
  assert.equal(await check('speech'), 401);
  await f.restart({ geminiRegistration });
  assert.equal(await check('library'), 401);
  assert.equal((await register(f, { ...registration, redirect_uris: [alternate] })).status, 400);
});

test('Gemini production bootstrap excludes test environments and requires one literal production callback', async t => {
  const f = await fixture(t, { geminiRegistration: { googleProductionCallbacks: true, services: ['library'] } });
  for (const redirect_uris of [
    [], [googleCallback, googleCallback + '-other'],
    ['https://oauth-redirect-sandbox.googleusercontent.com/r/example'],
    ['https://oauth-redirect-test.googleusercontent.com/a/example'],
    ['https://client.example.org/r/example'], ['http://oauth-redirect.googleusercontent.com/a/example'],
    [googleCallback + '/extra'], [googleCallback + '?version=1'], [googleCallback + '#section'], [42]
  ]) {
    const response = await register(f, { ...registration, redirect_uris });
    assert.equal(response.status, 400);
    assert.equal(response.headers.has('location'), false);
    assert.deepEqual(await response.json(), { error: 'invalid_redirect_uri' });
  }
  assert.equal(f.db.prepare('SELECT count(*) AS total FROM gemini_clients').get().total, 0);
  assert.equal((await register(f)).status, 429);
});

test('Gemini DCR defaults to client_secret_basic and authorization code only', async t => {
  const f = await fixture(t, { geminiRegistration });
  const response = await register(f, { redirect_uris: [googleCallback] });
  assert.equal(response.status, 201);
  const client = await response.json();
  assert.equal(client.token_endpoint_auth_method, 'client_secret_basic');
  assert.deepEqual(client.grant_types, ['authorization_code']);
  const flow = await authorization(f, 'library', 'library:read', client);
  const authorized = await flow.exchange((await flow.complete()).get('code'));
  assert.equal(authorized.status, 200);
  const tokens = await authorized.json();
  assert.ok(tokens.access_token && !tokens.refresh_token);
  assert.equal((await f.mcp('/mcp/library', tokens.access_token, 'tools/list')).status, 200);
});

test('Gemini DCR keeps registration, grants and credentials isolated across restarts and profile changes', async t => {
  const policy = { ...geminiRegistration, services: ['speech', 'library'] };
  const f = await fixture(t, { geminiRegistration: policy });
  const first = await (await register(f)).json();
  const second = await (await register(f)).json();
  assert.ok(first.client_id !== second.client_id && first.client_secret !== second.client_secret);
  await f.restart();
  const other = await authorization(f, 'speech', 'speech:send', first);
  const invalid = new URL((await other.begin()).headers.get('location'));
  assert.equal(invalid.searchParams.get('error'), 'invalid_target');
  const flow = await authorization(f, 'library', registration.scope, first);
  const grant = await flow.exchange((await flow.complete()).get('code'));
  const tokens = await grant.json();
  assert.ok(tokens.access_token);
  const check = async () => (await f.mcp('/mcp/library', tokens.access_token, 'tools/list')).status;
  await f.restart();
  assert.equal(await check(), 200);
  await f.restart({ geminiRegistration });
  assert.equal(await check(), 401);
  await f.restart();
  assert.equal(await check(), 401);
  const fresh = await (await register(f)).json();
  const consent = await authorization(f, 'library', registration.scope, fresh);
  const freshToken = await (await consent.exchange((await consent.complete()).get('code'))).json();
  assert.equal((await f.mcp('/mcp/library', freshToken.access_token, 'tools/list')).status, 200);
  await f.restart({ geminiRegistration: undefined });
  assert.equal((await register(f)).status, 404);
  const meta = await (await fetch(f.origin + '/.well-known/oauth-authorization-server')).json();
  assert.equal(Object.hasOwn(meta, 'registration_endpoint'), false);
  await f.restart();
  assert.equal((await f.mcp('/mcp/library', freshToken.access_token, 'tools/list')).status, 401);
});

test('DCR survives upstream token rotation but requires new consent for a different file', async t => {
  const mock = await mockUpstream(t, { modern: true });
  const path = tokenFile(t, 'first');
  const library = { ...sample.services.library, upstream: mock.url + '/mcp', upstreamBearerTokenFile: path };
  const f = await fixture(t, { geminiRegistration, overrides: { library } });
  const client = await (await register(f)).json();
  const flow = await authorization(f, 'library', registration.scope, client);
  const tokens = await (await flow.exchange((await flow.complete()).get('code'))).json();
  const call = () => f.mcp('/mcp/library', tokens.access_token, 'tools/call',
    { name: 'find_books', arguments: { title: 'test' } });
  writeFileSync(path, 'rotated');
  assert.equal((await call()).status, 200);
  assert.equal(mock.requests.at(-1).headers.authorization, 'Bearer first');
  await f.restart();
  assert.equal((await call()).status, 200);
  assert.equal(mock.requests.at(-1).headers.authorization, 'Bearer rotated');
  const changed = { ...library, upstreamBearerTokenFile: tokenFile(t, 'rotated') };
  await f.restart({ services: { speech: standard.services.speech, library: changed } });
  assert.equal((await call()).status, 401);
  assert.equal(mock.requests.filter(x => x.method === 'tools/call').length, 2);
});

test('Gemini DCR checks assigned callback and metadata, leaving no registrations on rejection', async t => {
  const f = await fixture(t, { geminiRegistration });
  for (const change of [
    { redirect_uris: [] }, { redirect_uris: [googleCallback, googleCallback] },
    { redirect_uris: ['https://oauth-redirect.googleusercontent.com/r/different-client'] },
    { redirect_uris: [googleCallback, 'https://client.example.org/callback'] },
    { redirect_uris: [googleCallback + '?version=1'] }
  ]) {
    const response = await register(f, { ...registration, ...change });
    assert.equal(response.status, 400);
    assert.equal(response.headers.has('location'), false);
    assert.deepEqual(await response.json(), { error: 'invalid_redirect_uri' });
  }
  for (const change of [
    { client_id: 'dev-client' }, { client_secret: 'supplied' }, { services: ['speech'] },
    { scope: 'speech:send' }, { grant_types: ['client_credentials'] }
  ]) {
    const response = await register(f, { ...registration, ...change });
    assert.equal(response.status, 400);
    assert.deepEqual(await response.json(), { error: 'invalid_client_metadata' });
  }
  const limited = await register(f);
  assert.equal(limited.status, 429);
  assert.equal(limited.headers.get('retry-after'), '60');
  assert.equal(f.db.prepare('SELECT count(*) AS total FROM gemini_clients').get().total, 0);
  assert.equal((await f.mcp('/mcp/speech-key', f.key, 'tools/list')).status, 200);
});

test('Gemini DCR accepts bounded JSON only and exposes no management routes', async t => {
  const f = await fixture(t, { geminiRegistration });
  assert.equal((await fetch(f.origin + '/register')).status, 405);
  assert.equal((await fetch(f.origin + '/reg')).status, 404);
  assert.equal((await register(f, registration, { headers: { 'Content-Type': 'text/plain' } })).status, 415);
  assert.equal((await register(f, { ...registration, client_name: 'a'.repeat(4200) })).status, 413);
  for (const change of [
    { client_name: ' ' }, { token_endpoint_auth_method: 'none' }, { response_types: ['token'] },
    { client_uri: 'https://client.example.org' }, { application_type: 'native' }
  ]) assert.equal((await register(f, { ...registration, ...change })).status, 400);
  assert.equal((await register(f, [])).status, 400);
  const response = await register(f);
  assert.equal(response.status, 201);
  const client = await response.json();
  assert.equal((await fetch(f.origin + '/register/' + client.client_id)).status, 404);
});

test('Gemini DCR pending registrations are bounded and expire before approval', async t => {
  const f = await fixture(t, { geminiRegistration });
  const first = await (await register(f)).json();
  for (let i = 1; i < 8; i++) assert.equal((await register(f)).status, 201);
  assert.equal((await register(f)).status, 429);
  const lookup = f.db.prepare('SELECT expires, approved FROM gemini_clients WHERE id=?');
  const row = lookup.get(first.client_id);
  assert.equal(row.approved, 0);
  assert.equal(row.expires, first.client_id_issued_at + 900);
  f.db.prepare('UPDATE gemini_clients SET expires=0 WHERE id=?').run(first.client_id);
  const stale = await authorization(f, 'library', registration.scope, first);
  const refused = await stale.begin();
  assert.equal(refused.status, 400);
  assert.equal(refused.headers.has('location'), false);
  assert.equal((await register(f)).status, 201);
  assert.equal(lookup.get(first.client_id), undefined);
});

test('Gemini DCR does not associate the approval of one resource with another registered service', async t => {
  const policy = { ...geminiRegistration, services: ['library', 'speech'] };
  const f = await fixture(t, { geminiRegistration: policy });
  const client = await (await register(f, { ...registration, scope: 'library:read speech:send offline_access' })).json();
  const first = await authorization(f, 'library', 'library:read', client);
  const invalidExchange = await first.exchange((await first.complete()).get('code'),
    { code_verifier: randomBytes(32).toString('base64url') });
  assert.equal((await invalidExchange.json()).error, 'invalid_grant');
  const flow = await authorization(f, 'library', 'library:read', client);
  const granted = await (await flow.exchange((await flow.complete()).get('code'))).json();
  const denied = await authorization(f, 'speech', 'speech:send', client);
  assert.equal((await denied.complete('deny')).get('error'), 'access_denied');
  assert.equal((await f.mcp('/mcp/speech', granted.access_token, 'tools/list')).status, 401);
  const sdk = new Client({ name: 'example-client', version: '1.0' }, { versionNegotiation: { mode: { pin: modernVersion } } });
  t.after(() => sdk.close());
  await sdk.connect(new StreamableHTTPClientTransport(new URL(flow.resource), {
    requestInit: { headers: { Authorization: 'Bearer ' + granted.access_token } }
  }));
  assert.deepEqual((await sdk.listTools()).tools.map(tool => tool.name), ['find_books']);
  const row = f.db.prepare('SELECT expires, approved FROM gemini_clients WHERE id=?').get(client.client_id);
  assert.equal(row.approved, 1);
  assert.equal(row.expires, client.client_secret_expires_at);
  f.db.prepare('UPDATE gemini_clients SET expires=0 WHERE id=?').run(client.client_id);
  assert.equal((await f.mcp('/mcp/library', granted.access_token, 'tools/list')).status, 401);
});

const chatgptCallback = 'https://chatgpt.com/connector_platform_oauth_redirect';
const chatgptRegistration = { services: ['speech'] };
const chatgptRequest = {
  client_name: 'Example client', redirect_uris: [chatgptCallback],
  token_endpoint_auth_method: 'client_secret_post',
  grant_types: ['authorization_code', 'refresh_token'], response_types: ['code']
};

test('ChatGPT DCR: issuer identification, approval, S256, token exchange and speech-only access', async t => {
  const f = await fixture(t, { chatgptRegistration });
  const path = '/mcp/speech';
  const protectedResource = await (await fetch(f.origin + '/.well-known/oauth-protected-resource' + path)).json();
  assert.equal(protectedResource.resource, f.origin + path);
  assert.deepEqual(protectedResource.authorization_servers, [f.origin]);
  assert.deepEqual(protectedResource.scopes_supported, ['speech:send']);
  const created = await register(f, chatgptRequest);
  assert.equal(created.status, 201);
  assert.equal(created.headers.get('cache-control'), 'no-store');
  const client = await created.json();
  assert.equal(client.token_endpoint_auth_method, 'client_secret_post');
  assert.deepEqual(client.redirect_uris, [chatgptCallback]);
  assert.deepEqual(client.scope.split(' ').sort(), ['offline_access', 'openid', 'speech:send']);
  assert.ok(!client.access_token && !client.refresh_token);
  assert.equal((await f.mcp(path, client.client_secret, 'tools/list')).status, 401);

  const flow = () => authorization(f, 'speech', 'openid speech:send offline_access', client);
  const { begin, query, meta } = await flow();
  assert.equal(meta.issuer, f.origin);
  assert.equal(meta.authorization_response_iss_parameter_supported, true);
  assert.notEqual(meta.client_id_metadata_document_supported, true);
  assert.equal(meta.registration_endpoint, f.origin + '/register');
  assert.deepEqual(meta.code_challenge_methods_supported, ['S256']);
  assert.ok(meta.token_endpoint_auth_methods_supported.includes('client_secret_post'));
  const { code_challenge, code_challenge_method, ...noPkce } = query;
  for (const request of [noPkce, { ...query, resource: f.origin + '/mcp/library' },
    { ...query, scope: 'library:read' }]) {
    const response = await begin(request);
    const redirect = new URL(response.headers.get('location'));
    assert.equal(redirect.origin + redirect.pathname, chatgptCallback);
    assert.equal(redirect.searchParams.get('iss'), meta.issuer);
    assert.equal(redirect.searchParams.get('state'), query.state);
    assert.ok(redirect.searchParams.has('error') && !redirect.searchParams.has('code'));
  }
  const denial = await (await flow()).complete('deny');
  assert.equal(denial.get('error'), 'access_denied');
  assert.ok(!denial.has('code'));
  const consent = await flow();
  const result = await consent.complete('allow', text => {
    assert.match(text, /自動登録（ChatGPT 用）。申告名は未確認/);
    assert.ok(text.includes(chatgptCallback) && text.includes('appdock_speech_speak'));
    assert.ok(!text.includes('find_books') && !text.includes(client.client_secret));
  });
  const exchanged = await consent.exchange(result.get('code'));
  assert.equal(exchanged.status, 200);
  const tokens = await exchanged.json();
  assert.ok(tokens.access_token && tokens.refresh_token && tokens.id_token);
  const listed = await (await f.mcp(path, tokens.access_token, 'tools/list')).json();
  assert.deepEqual(listed.result.tools.map(tool => tool.name), ['appdock_speech_speak']);
  assert.equal((await f.mcp('/mcp/library', tokens.access_token, 'tools/list')).status, 401);
  assert.equal(f.seen.length, 0);
});

test('ChatGPT DCR accepts only the exact stable callback and never borrows another profile', async t => {
  const f = await fixture(t, { geminiRegistration });
  assert.equal((await register(f, chatgptRequest)).status, 400);
  await f.restart({ chatgptRegistration });
  for (const redirect_uris of [
    [chatgptCallback + '/'], [chatgptCallback + '?source=example'], [chatgptCallback + '#example'],
    [chatgptCallback, googleCallback], [chatgptCallback, chatgptCallback], ['https://chatgpt.com/connector/oauth/example']
  ]) {
    const response = await register(f, { ...chatgptRequest, redirect_uris });
    assert.equal(response.status, 400);
    assert.deepEqual(await response.json(), { error: 'invalid_redirect_uri' });
  }
  for (const change of [{ scope: 'library:read' }, { client_uri: 'https://example.org/' },
    { services: ['library'] }]) {
    const response = await register(f, { ...chatgptRequest, ...change });
    assert.equal(response.status, 400);
    assert.deepEqual(await response.json(), { error: 'invalid_client_metadata' });
  }
  const client = await (await register(f, { ...chatgptRequest, client_name: 'Gemini' })).json();
  assert.ok(client.scope.includes('speech:send') && !client.scope.includes('library:read'));
  assert.equal((await register(f)).status, 429);
});

test('Adding, changing and disabling ChatGPT preserves existing Gemini registrations and tokens', async t => {
  const gemini = { googleProductionCallbacks: true, services: ['library'] };
  const f = await fixture(t, { geminiRegistration: gemini });
  const google = await (await register(f)).json();
  const googleFlow = await authorization(f, 'library', registration.scope, google);
  const tokens = await (await googleFlow.exchange((await googleFlow.complete('allow', text => {
    assert.match(text, /自動登録（Gemini 用）/);
  })).get('code'))).json();
  const row = () => f.db.prepare('SELECT * FROM gemini_clients WHERE id=?').get(google.client_id);
  const before = row();
  assert.equal(before.approved, 1);
  // Pin the on-disk fingerprint of the previous Google-only implementation.
  const { scope, upstream, toolMode, tools, skills } = sample.services.library;
  assert.equal(before.policy, createHash('sha256').update(JSON.stringify([
    'googleProductionCallbacks', [[googleFlow.resource, scope, upstream, toolMode, tools, skills]]
  ])).digest('hex'));
  async function checkGemini() {
    assert.deepEqual(row(), before);
    assert.equal((await f.mcp('/mcp/library', tokens.access_token, 'tools/list')).status, 200);
    assert.equal((await f.mcp('/mcp/speech', tokens.access_token, 'tools/list')).status, 401);
  }
  await f.restart({ chatgptRegistration });
  await checkGemini();
  const chat = await (await register(f, chatgptRequest)).json();
  const chatFlow = await authorization(f, 'speech', 'speech:send', chat);
  const granted = await (await chatFlow.exchange((await chatFlow.complete()).get('code'))).json();
  const checkChat = async () => (await f.mcp('/mcp/speech', granted.access_token, 'tools/list')).status;
  await f.restart({ chatgptRegistration });
  assert.equal(await checkChat(), 200);
  await checkGemini();
  await f.restart({ chatgptRegistration: { services: ['speech', 'library'] } });
  assert.equal(await checkChat(), 401);
  await checkGemini();
  await f.restart();
  assert.equal((await register(f, chatgptRequest)).status, 400);
  await checkGemini();
  const refreshed = await fetch(googleFlow.meta.token_endpoint, tokenForm({
    grant_type: 'refresh_token', refresh_token: tokens.refresh_token, resource: googleFlow.resource,
    client_id: google.client_id, client_secret: google.client_secret
  }));
  assert.equal(refreshed.status, 200);
  const next = await refreshed.json();
  assert.equal((await f.mcp('/mcp/library', next.access_token, 'tools/list')).status, 200);
});

test('ChatGPT scopes require independent consent and survive a Gemini-only policy change', async t => {
  const f = await fixture(t, { geminiRegistration, chatgptRegistration: { services: ['speech', 'library'] } });
  const client = await (await register(f, chatgptRequest)).json();
  const speech = await authorization(f, 'speech', 'speech:send', client);
  const granted = await (await speech.exchange((await speech.complete()).get('code'))).json();
  const library = await authorization(f, 'library', 'library:read', client);
  assert.equal((await library.complete('deny')).get('error'), 'access_denied');
  await f.restart({ geminiRegistration: undefined });
  assert.equal((await register(f)).status, 400);
  assert.equal((await f.mcp('/mcp/speech', granted.access_token, 'tools/list')).status, 200);
  assert.equal((await f.mcp('/mcp/library', granted.access_token, 'tools/list')).status, 401);
  const second = await authorization(f, 'library', 'library:read', client);
  const token = await (await second.exchange((await second.complete()).get('code'))).json();
  assert.equal((await f.mcp('/mcp/library', token.access_token, 'tools/list')).status, 200);
  assert.equal((await f.mcp('/mcp/speech', token.access_token, 'tools/list')).status, 401);
});

const claudeCallback = 'https://claude.ai/api/mcp/auth_callback';
const claudeRegistration = { services: ['speech'] };
const claudeRequest = { ...chatgptRequest, redirect_uris: [claudeCallback] };

test('Claude DCR requires an opt-in exact callback with the existing metadata and service limits', async t => {
  const f = await fixture(t, { claudeRegistration });
  for (const redirect_uris of [
    [claudeCallback + '/'], [claudeCallback + '?source=example'], [claudeCallback + '#section'],
    [claudeCallback, chatgptCallback], [chatgptCallback], [googleCallback]
  ]) {
    const result = await register(f, { ...claudeRequest, redirect_uris });
    assert.equal(result.status, 400);
    assert.deepEqual(await result.json(), { error: 'invalid_redirect_uri' });
  }
  for (const change of [{ scope: 'library:read' }, { client_uri: 'https://example.org/' },
    { token_endpoint_auth_method: 'none' }]) {
    const result = await register(f, { ...claudeRequest, ...change });
    assert.equal(result.status, 400);
    assert.deepEqual(await result.json(), { error: 'invalid_client_metadata' });
  }
  assert.equal((await register(f, claudeRequest)).status, 201);
  assert.equal((await register(f, claudeRequest)).status, 429);
});

test('Claude can join Gemini and ChatGPT without changing existing registrations or access', async t => {
  const f = await fixture(t, { geminiRegistration, chatgptRegistration });
  assert.equal((await register(f, claudeRequest)).status, 400);
  const authorize = async (body, service, scope) => {
    const created = await register(f, body);
    assert.equal(created.status, 201);
    const client = await created.json();
    const flow = await authorization(f, service, scope, client);
    const tokens = await (await flow.exchange((await flow.complete()).get('code'))).json();
    return { client, tokens, flow };
  };
  const google = await authorize(registration, 'library', registration.scope);
  const chat = await authorize(chatgptRequest, 'speech', 'speech:send openid offline_access');
  const rows = () => f.db.prepare('SELECT * FROM gemini_clients WHERE id IN (?, ?) ORDER BY id')
    .all(google.client.client_id, chat.client.client_id);
  const before = rows();
  assert.equal(before.length, 2);
  const access = async (service, token) => (await f.mcp('/mcp/' + service, token, 'tools/list')).status;
  async function checkExisting() {
    assert.deepEqual(rows(), before);
    assert.equal(await access('library', google.tokens.access_token), 200);
    assert.equal(await access('speech', chat.tokens.access_token), 200);
  }
  await f.restart({ claudeRegistration });
  await checkExisting();
  const created = await register(f, claudeRequest);
  assert.equal(created.status, 201);
  const client = await created.json();
  assert.deepEqual(client.redirect_uris, [claudeCallback]);
  assert.equal(await access('speech', client.client_secret), 401);
  const flow = () => authorization(f, 'speech', 'speech:send offline_access', client);
  const { begin, query } = await flow();
  const { code_challenge, code_challenge_method, ...noPkce } = query;
  for (const request of [noPkce, { ...query, resource: google.flow.resource }]) {
    const url = new URL((await begin(request)).headers.get('location'));
    assert.equal(url.origin + url.pathname, claudeCallback);
    assert.ok(url.searchParams.has('error') && !url.searchParams.has('code'));
  }
  assert.equal((await (await flow()).complete('deny')).get('error'), 'access_denied');
  const consent = await flow();
  const code = (await consent.complete('allow', text => {
    assert.match(text, /自動登録（Claude 用）。申告名は未確認/);
    assert.ok(text.includes(claudeCallback) && text.includes('appdock_speech_speak'));
  })).get('code');
  const granted = await (await consent.exchange(code)).json();
  assert.ok(granted.access_token && granted.refresh_token);
  await f.restart({ claudeRegistration });
  assert.equal(await access('speech', granted.access_token), 200);
  assert.equal(await access('library', granted.access_token), 401);
  await checkExisting();
  await f.restart();
  assert.equal(await access('speech', granted.access_token), 401);
  await checkExisting();
  for (const { client, tokens, flow } of [google, chat]) {
    const response = await fetch(flow.meta.token_endpoint, tokenForm({
      grant_type: 'refresh_token', refresh_token: tokens.refresh_token, resource: flow.resource,
      client_id: client.client_id, client_secret: client.client_secret
    }));
    assert.equal(response.status, 200);
  }
});

test('DCR defaults offer all OAuth entries but grant only the selected MCP URL for each provider', async t => {
  const f = await fixture(t, {
    geminiRegistration: { googleProductionCallbacks: true }, chatgptRegistration: {}, claudeRegistration: {},
    overrides: {
      archive: { ...sample.services.library, scope: 'archive:read', auth: ['apiKey'],
        apiKeyHashes: { test: randomBytes(32).toString('hex') } }
    }
  });
  const entries = [
    { id: 'library', scope: 'library:read', tool: 'find_books' },
    { id: 'speech', scope: 'speech:send', tool: 'appdock_speech_speak' }
  ];
  for (const callback of [googleCallback, chatgptCallback, claudeCallback]) {
    const body = { ...chatgptRequest, redirect_uris: [callback] };
    assert.equal((await register(f, { ...body, scope: 'archive:read' })).status, 400);
    const created = await register(f, body);
    assert.equal(created.status, 201);
    const client = await created.json();
    const advertised = client.scope.split(' ').filter(s => !['openid', 'offline_access'].includes(s));
    assert.deepEqual(advertised.sort(), ['library:read', 'speech:send']);
    const granted = new Map();
    for (const entry of entries) {
      const flow = await authorization(f, entry.id, entry.scope, client);
      const ambiguous = await flow.begin({ ...flow.query, scope: 'library:read speech:send' });
      const rejected = new URL(ambiguous.headers.get('location')).searchParams;
      assert.ok(rejected.has('error') && !rejected.has('code'));
      const result = await flow.complete('allow', html => {
        assert.ok(html.includes(flow.resource) && html.includes(entry.scope) && html.includes(entry.tool));
        assert.ok(!html.includes(entries.find(other => other !== entry).tool));
      });
      const exchange = await flow.exchange(result.get('code'));
      assert.equal(exchange.status, 200);
      const token = await exchange.json();
      assert.equal(token.scope, entry.scope);
      granted.set(entry, token.access_token);
    }
    for (const [entry, token] of granted) {
      for (const target of entries) {
        const response = await f.mcp('/mcp/' + target.id, token, 'tools/list');
        assert.equal(response.status, target === entry ? 200 : 401);
        if (target === entry) assert.deepEqual((await response.json()).result.tools.map(t => t.name), [entry.tool]);
      }
      assert.equal((await f.mcp('/mcp/archive-key', token, 'tools/list')).status, 401);
    }
  }
});
