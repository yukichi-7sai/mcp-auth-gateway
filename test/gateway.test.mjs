import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { createHash, randomBytes, scryptSync } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { NodeStreamableHTTPServerTransport, toNodeHandler } from '@modelcontextprotocol/node';
import { createMcpHandler, Server } from '@modelcontextprotocol/server';
import { buildGateway } from '../src/gateway.mjs';
import { localConfig } from '../scripts/setup.mjs';
import sample from '../examples/gateway.json' with { type: 'json' };
import owner from '../examples/speech-owner.json' with { type: 'json' };

const { jwks } = localConfig().config;

async function fixture(t,{forward,upstream,libraryUpstream,speech}={}){
  const reserve=createServer();
  reserve.listen(0,'127.0.0.1');await once(reserve,'listening');
  const port=reserve.address().port;
  await new Promise(r=>reserve.close(r));
  const origin='http://127.0.0.1:'+port;
  const key=randomBytes(32).toString('base64url'), secret=randomBytes(32).toString('base64url');
  const password=randomBytes(20).toString('base64url'), salt=randomBytes(16);
  const seen=[];
  const config={
    origin,jwks,cookieKey:randomBytes(32).toString('hex'),passwordHash:salt.toString('hex')+':'+scryptSync(password,salt,64).toString('hex'),
    services:{
      library: { ...sample.services.library, upstream: libraryUpstream ?? sample.services.library.upstream },
      speech:speech??{upstream:upstream??'http://127.0.0.1:18765/mcp',connectionName:'test-target',tools:['appdock_speech_speak'],apiKeyHashes:{test:createHash('sha256').update(key).digest('hex')}},
      'game-achievements':{upstream:'http://127.0.0.1:18766/mcp',tools:['steam_summary']}
    },
    oauthClients:[{id:'dev-client',secret,redirectUris:['http://127.0.0.1:40899/callback'],services:['speech', 'library']}]
  };
  const db=new DatabaseSync(':memory:');
  const server=buildGateway(config,{db,forward:(upstream||libraryUpstream)?undefined:forward??(async (_entry,name,args)=>{seen.push({name,args});return {content:[{type:'text',text:'test result'}]};})});
  server.listen(port,'127.0.0.1');await once(server,'listening');
  t.after(async()=>{await new Promise(r=>server.close(r));db.close();});
  const mcp=(path,token,method,params)=>fetch(origin+path,{method:'POST',headers:{'Content-Type':'application/json',Accept:'application/json, text/event-stream',...(token?{Authorization:'Bearer '+token}:{})},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})});
  return {origin,key,secret,password,mcp,seen};
}

test('fixed key is service-specific and only allowed tools and args are forwarded',async t=>{
  const {key,mcp,seen,origin}=await fixture(t);
  const path='/mcp/speech-key';
  assert.equal((await mcp(path,null,'tools/list')).status,401);
  assert.equal((await mcp(path,'wrong','tools/list')).status,401);
  assert.equal((await mcp('/mcp/speech',key,'tools/list')).status,401);
  assert.equal((await mcp('/mcp/game-achievements-key',key,'tools/list')).status,404);
  assert.equal((await fetch(origin+'/not-published')).status,404);
  const listed=await (await mcp(path,key,'tools/list')).json();
  assert.deepEqual(listed.result.tools.map(x=>x.name),['appdock_speech_speak']);
  assert.equal(Object.hasOwn(listed.result.tools[0].inputSchema.properties, 'connectionName'), false);
  for(const [name,args] of [['steam_summary',{}],['appdock_speech_speak',{text:'ok',connectionName:'other'}],['appdock_speech_speak',{text:' '}]]){
    const r=await (await mcp(path,key,'tools/call',{name,arguments:args})).json();
    assert.equal(r.result.isError,true);
  }
  const text = '長'.repeat(401);
  const r=await (await mcp(path,key,'tools/call',{name:'appdock_speech_speak',arguments:{text}})).json();
  assert.equal(r.result.structuredContent.accepted,true);
  assert.deepEqual(seen,[{name:'appdock_speech_speak',args:{text,connectionName:'test-target'}}]);
  const busy=await (await mcp(path,key,'tools/call',{name:'appdock_speech_speak',arguments:{text:'second'}})).json();
  assert.equal(busy.result.isError,true);
  assert.equal((await mcp(path,key,'tools/call',{name:'appdock_speech_speak',arguments:{text:'x'.repeat(18000)}})).status,413);
});

const redirect_uri = 'http://127.0.0.1:40899/callback';
const tokenForm = values => ({ method: 'POST', body: new URLSearchParams(values), redirect: 'manual' });

async function authorization(f, service = 'speech', scope = 'speech:send offline_access') {
  const { origin, password } = f;
  const resource = origin + '/mcp/' + service;
  const meta = await (await fetch(origin + '/.well-known/oauth-authorization-server')).json();
  const verifier = randomBytes(32).toString('base64url');
  const query = {
    client_id: 'dev-client', redirect_uri, response_type: 'code',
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
    assert.ok(csp.includes("form-action 'self' " + new URL(redirect_uri).origin + ";"));
    assert.match(csp, /frame-ancestors 'none'/);
    const value = (await r.text()).match(/name="nonce" value="([a-f0-9]+)"/)?.[1];
    assert.ok(value);
    return value;
  }
  async function complete(decision = 'allow') {
    const first = await begin();
    assert.match(first.headers.get('location') ?? '', /\/approve\//);
    const login = await next(first);
    const loginToken = await nonce(login);
    const bad = await request(login.url, form({ nonce: 'invalid', password, decision: 'login' }));
    assert.equal(bad.status, 403);
    const logged = await request(login.url, form({ nonce: loginToken, password, decision: 'login' }));
    assert.equal(logged.status, 303);
    const consent = await next(await next(logged));
    const result = await request(consent.url, form({ nonce: await nonce(consent), decision }));
    assert.equal(result.status, 303);
    const callback = new URL((await next(result)).headers.get('location'));
    assert.equal(callback.origin + callback.pathname, redirect_uri);
    assert.equal(callback.searchParams.get('state'), query.state);
    return callback.searchParams;
  }
  const exchange = (code, overrides) => request(meta.token_endpoint, tokenForm({
    grant_type: 'authorization_code', code, redirect_uri, code_verifier: verifier, resource,
    client_id: query.client_id, client_secret: f.secret, ...overrides
  }));
  return { begin, complete, exchange, meta, query, resource };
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
  const denied = await begin({ ...query, resource: origin + '/mcp/game-achievements' });
  assert.equal(new URL(denied.headers.get('location')).searchParams.get('error'), 'invalid_target');
  const code = (await complete()).get('code');
  assert.ok(code);
  const tokens = await exchange(code);
  assert.equal(tokens.status, 200);
  const payload = await tokens.json();
  assert.ok(payload.access_token && payload.refresh_token);
  assert.equal((await mcp('/mcp/speech', payload.access_token, 'tools/list')).status, 200);
  assert.equal((await mcp('/mcp/game-achievements', payload.access_token, 'tools/list')).status, 401);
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

test('an omitted legacy destination allows caller selection but keeps the public rate policy', async t => {
  const speech = { upstream: owner.services.speech.upstream, tools: ['appdock_speech_speak'] };
  const f = await speechFixture(t, { speech });
  assert.equal((await f.list()).tools[0].inputSchema.properties.connectionName.type, 'string');
  const args = { text: 'ok', connectionName: 'room-b' };
  assert.equal((await f.call(args)).structuredContent.accepted, true);
  assert.deepEqual(f.seen[0].args, args);
  assert.equal((await f.call(args)).isError, true);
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

test('startup rejects non-local upstreams and unknown tools',()=>{
  const base={origin:'http://127.0.0.1:18873',cookieKey:'a'.repeat(64),passwordHash:'a'.repeat(32)+':'+ 'b'.repeat(128)};
  const build=(upstream,tools)=>buildGateway({...base,services:{speech:{upstream,tools,connectionName:'fixture'}}});
  assert.throws(()=>build('https://example.com/mcp',['appdock_speech_speak']),/loopback/);
  assert.throws(()=>build('http://127.0.0.1:18765/mcp',['unknown']),/allowlist/);
});

async function mockUpstream(t, { stateful = false, cleanup, toolTimeout = false, modern = false, reply } = {}) {
  const seen = [], deletes = [], closed = [], requests = [];
  const sessionId = stateful ? randomBytes(16).toString('hex') : undefined;
  let session;
  function makeServer() {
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
    if (reply && body?.method === 'tools/call' && req.url === '/mcp') return reply(res, body.id);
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
  assert.deepEqual(seen,[{name:'appdock_speech_speak',arguments:{text:'fixture message',connectionName:'test-target'}}]);
  assert.deepEqual(deletes, [], 'stateless upstreams receive no session cleanup request');
  assert.deepEqual(requests.filter(x => x.body).map(x => x.method),
    ['server/discover', 'initialize', 'notifications/initialized', 'tools/call']);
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
  assert.deepEqual(f.seen, [{ name, args: { text: 'test', connectionName: 'test-target' } }]);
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
    const { requests, seen, url } = await mockUpstream(t, { modern: true, reply });
    const f = await fixture(t, { upstream: url + '/mcp' });
    const response = await f.mcp('/mcp/speech-key', f.key, 'tools/call',
      { name: 'appdock_speech_speak', arguments: { text: 'test' } });
    assert.equal((await response.json()).result.isError, true);
    assert.deepEqual(requests.map(x => [x.path, x.method]), [['/mcp', 'server/discover'], ['/mcp', 'tools/call']]);
    assert.deepEqual(seen, []);
  });
}
