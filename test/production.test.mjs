import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { request } from 'node:http';
import {
  chmodSync, mkdtempSync, readFileSync, readdirSync, rmSync, rmdirSync, statSync, symlinkSync, unlinkSync, writeFileSync
} from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { DatabaseSync } from 'node:sqlite';
import { buildGateway } from '../src/gateway.mjs';
import { localConfig, productionConfig, saveConfig } from '../scripts/setup.mjs';
import sample from '../examples/gateway.json' with { type: 'json' };
import catalogs from '../examples/all-tools.json' with { type: 'json' };
import speech from '../examples/speech.json' with { type: 'json' };
import gemini from '../examples/gemini-registration.json' with { type: 'json' };

const local = localConfig();
const production = productionConfig('https://gateway.example.org:10000', sample);

async function fixture(t, config) {
  const db = new DatabaseSync(':memory:');
  const server = buildGateway(config, { db, forward: async () => ({ content: [] }) });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    db.close();
  });
  // Simulate TLS termination. All requests stay on the ephemeral loopback listener.
  return (path, { key, method = 'GET', headers = {}, body } = {}) => new Promise((resolve, reject) => {
    const req = request({
      hostname: '127.0.0.1', port: server.address().port, path, method,
      headers: {
        Host: new URL(config.origin).host,
        Accept: 'application/json, text/event-stream',
        'Content-Type': 'application/json',
        ...(key ? { Authorization: 'Bearer ' + key } : {}), ...headers
      }
    }, res => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', chunk => { body += chunk; });
      res.on('end', () => resolve({
        status: res.statusCode, headers: res.headers, json: () => JSON.parse(body)
      }));
    });
    req.on('error', reject);
    req.end(method === 'POST' ? JSON.stringify(body ?? { jsonrpc: '2.0', id: 1, method: 'tools/list' }) : undefined);
  });
}

for (const port of [8443, 10000]) {
  test('OAuth discovery retains the complete public origin on port ' + port, async t => {
    const origin = 'https://gateway.example.org:' + port;
    const call = await fixture(t, {
      ...production.config, origin, services: { ...sample.services, ...speech.services },
      oauthClients: [{ ...production.config.oauthClients[0], services: ['library', 'speech'] }]
    });
    for (const [id, scope] of [['library', 'library:read'], ['speech', 'speech:send']]) {
      const path = '/mcp/' + id;
      const metadata = '/.well-known/oauth-protected-resource' + path;
      const response = await call(path, { method: 'POST' });
      assert.equal(response.status, 401);
      assert.equal(response.headers['www-authenticate'],
        'Bearer resource_metadata="' + origin + metadata + '", scope="' + scope + '"');
      assert.deepEqual((await call(metadata)).json(), {
        resource: origin + path, scopes_supported: [scope], authorization_servers: [origin],
        bearer_methods_supported: ['header']
      });
      assert.equal((await call(path + '-key')).status, 404);
    }
    for (const suffix of ['oauth-authorization-server', 'openid-configuration']) {
      const res = await call('/.well-known/' + suffix);
      assert.equal(res.status, 200);
      const meta = res.json();
      assert.equal(meta.issuer, origin);
      assert.equal(meta.authorization_endpoint, origin + '/auth');
      assert.equal(meta.token_endpoint, origin + '/token');
      assert.equal(meta.jwks_uri, origin + '/jwks');
      assert.deepEqual(meta.code_challenge_methods_supported, ['S256']);
      assert.deepEqual(meta.response_types_supported, ['code']);
      assert.deepEqual(meta.grant_types_supported.sort(), ['authorization_code', 'refresh_token']);
      assert.deepEqual(meta.scopes_supported.sort(), ['library:read', 'offline_access', 'openid', 'speech:send']);
      for (const key of ['registration_endpoint', 'userinfo_endpoint', 'end_session_endpoint', 'pushed_authorization_request_endpoint']) {
        assert.equal(Object.hasOwn(meta, key), false);
      }
    }
    assert.equal((await call('/jwks')).status, 200);
    assert.equal((await call('/.well-known/oauth-protected-resource')).status, 404);
    assert.equal((await call('/register', { method: 'POST' })).status, 404);
    assert.equal((await call('/mcp/library', { headers: { Host: 'gateway.example.org' } })).status, 421);
  });
}

test('authentication failures, authenticated requests and discovery have independent budgets', async t => {
  const config = structuredClone(local.config);
  config.services.speech.limits.requestsPerMinute = 1;
  const call = await fixture(t, config);
  const path = '/mcp/speech-key';
  const good = { key: local.bootstrap.localTestApiKey, method: 'POST' };
  const first = await call(path);
  assert.equal(first.status, 401);
  assert.equal(first.headers['www-authenticate'], 'Bearer realm="mcp-api-key"');
  assert.equal((await call(path)).status, 429);
  assert.equal((await call(path, good)).status, 200);
  assert.equal((await call(path, good)).status, 429);
  assert.equal((await call('/.well-known/oauth-authorization-server')).status, 200);
});

test('unbounded authenticated requests still leave a separate 240/min challenge budget', async t => {
  const config = structuredClone(local.config);
  config.services.speech.limits.requestsPerMinute = null;
  const call = await fixture(t, config);
  const path = '/mcp/speech-key';
  const good = { key: local.bootstrap.localTestApiKey, method: 'POST' };
  for (let i = 0; i <= 240; i++) {
    assert.equal((await call(path)).status, i < 240 ? 401 : 429);
    assert.equal((await call(path, good)).status, 200);
  }
});

test('API key access is explicit and cannot silently enable OAuth-only tools', async t => {
  const config = structuredClone(local.config);
  config.services.speech.auth = ['apiKey'];
  const call = await fixture(t, config);
  assert.equal((await call('/mcp/speech')).status, 404);
  assert.equal((await call('/.well-known/oauth-protected-resource/mcp/speech')).status, 404);
  assert.equal((await call('/.well-known/oauth-authorization-server')).status, 404);
  assert.equal((await call('/mcp/speech-key', { key: local.bootstrap.localTestApiKey, method: 'POST' })).status, 200);
  const apiKeyHashes = config.services.speech.apiKeyHashes;
  const service = { ...sample.services.library, apiKeyHashes };
  assert.throws(() => buildGateway({ ...config, services: { library: service } }), /apiKey auth/);
  const defaults = { ...service, auth: undefined };
  assert.throws(() => buildGateway({ ...config, services: { library: defaults } }), /apiKey auth/);
});

test('ambiguous service routes and unsafe or incomplete tool configs fail at startup', () => {
  const service = sample.services.library;
  const build = (s, name = 'library') => buildGateway({ ...local.config, services: { [name]: s } });
  assert.throws(() => build(service, 'library-key'), /Invalid service/);
  assert.throws(() => build({ ...service, upstream: 'http://127.0.0.1:18873/mcp' }), /loopback/);
  for (const limits of [null, { callsPerMinute: 0 }, { maxConcurrent: 0 }, { minIntervalMs: null }, { requestsPerMinute: -1 }]) {
    assert.throws(() => build({ ...service, limits }), /limit/);
  }
  assert.throws(() => build({ ...service, unexpected: true }), /unknown settings/);
  assert.throws(() => build({ ...service, tools: {} }), /allowlist/);
  const { tools, ...withoutTools } = service;
  assert.throws(() => build(withoutTools), /tools must be an object/);
  assert.throws(() => build({ ...withoutTools, skills: true }), /tools must be an object/);
  for (const toolMode of ['ALL', 'auto', null, true]) {
    assert.throws(() => build({ ...service, toolMode }), /Invalid toolMode/);
  }
  for (const tools of [service.tools, {}, null]) {
    assert.throws(() => build({ ...service, toolMode: 'all', tools }), /cannot be combined/);
  }
  for (const skills of ['true', 1, null, {}]) {
    assert.throws(() => build({ ...service, skills }), /skills must be a boolean/);
  }
  const tool = tools.find_books;
  const change = values => build({ ...service, tools: { search: { ...tool, ...values } } });
  assert.throws(() => change({ fixedArguments: { title: 'test' } }), /Fixed/);
  assert.throws(() => change({ inputSchema: { type: 'object', properties: {} } }), /closed/);
  assert.throws(() => change({ upstreamURL: 'unused' }), /unknown settings/);
});

test('upstream Bearer configuration rejects inline, malformed or unprotected secrets before startup', t => {
  const dir = mkdtempSync(join(tmpdir(), 'mcp-bearer-'));
  t.after(() => rmSync(dir, { recursive: true }));
  const path = join(dir, 'private-token');
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  const build = changes => buildGateway({ ...local.config, services: {
    speech: { ...local.config.services.speech, ...changes }
  } }, { db });
  assert.throws(() => build({ upstreamBearerToken: 'inline' }), /unknown settings/);
  const reject = upstreamBearerTokenFile => assert.throws(() => build({ upstreamBearerTokenFile }), error => {
    assert.match(error.message, /upstreamBearerTokenFile for speech/);
    assert.ok(!error.message.includes(dir) && !error.message.includes('secret-value'));
    return true;
  });
  for (const value of [null, false, {}, '', 'secret-value', './relative', '~/token', dir, path]) reject(value);
  for (const text of ['', '\n', 'Bearer secret-value', 'secret-value ', 'secret-value\r\nX-Test: 1', 'abc\n\n',
    'abc=def', '===', 'a'.repeat(8193)]) {
    writeFileSync(path, text, { mode: 0o600 });
    reject(path);
  }
  writeFileSync(path, 'secret-value\r\n');
  const link = join(dir, 'link');
  symlinkSync(path, link);
  reject(link);
  chmodSync(path, 0o644);
  reject(path);
  chmodSync(path, 0o600);
  chmodSync(dir, 0o755);
  reject(path);
  chmodSync(dir, 0o700);
  assert.doesNotThrow(() => build({ upstreamBearerTokenFile: path }));
});

test('production setup persists only the upstream token path and keeps the public route OAuth-only', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'mcp-private-'));
  t.after(() => rmSync(dir, { recursive: true }));
  const template = structuredClone(gemini);
  const path = join(dir, 'token');
  const token = 'synthetic-private-upstream-value';
  writeFileSync(path, token, { mode: 0o600 });
  template.services.library.upstreamBearerTokenFile = path;
  const result = productionConfig('https://gateway.example.org', template);
  const destination = join(dir, 'generated');
  saveConfig(result, destination);
  const config = JSON.parse(readFileSync(join(destination, 'config.json'), 'utf8'));
  assert.equal(config.services.library.upstreamBearerTokenFile, path);
  assert.equal(JSON.stringify(config).includes(token), false);
  assert.equal(readFileSync(join(destination, 'bootstrap.json'), 'utf8').includes(token), false);
  const call = await fixture(t, config);
  assert.equal((await call('/mcp/library-key')).status, 404);
  assert.equal((await call('/mcp/library', { method: 'POST', key: token })).status, 401);
  const meta = (await call('/.well-known/oauth-protected-resource/mcp/library')).json();
  assert.equal(JSON.stringify(meta).includes(path), false);
  assert.equal(JSON.stringify(meta).includes(token), false);
});

test('all-tools production template retains separate service grants without enabling key access', async t => {
  const { config } = productionConfig('https://gateway.example.org', catalogs);
  const call = await fixture(t, config);
  assert.deepEqual(config.oauthClients.map(c => c.services), [['library'], ['archive']]);
  for (const id of ['library', 'archive']) {
    const path = '/mcp/' + id;
    assert.equal((await call(path, { method: 'POST' })).status, 401);
    assert.equal((await call(path + '-key', { method: 'POST' })).status, 404);
    const meta = (await call('/.well-known/oauth-protected-resource' + path)).json();
    assert.equal(meta.resource, config.origin + path);
    assert.deepEqual(meta.scopes_supported, [id + ':use']);
  }
});

test('local keys cannot follow a config into production, even without an environment label', () => {
  const origin = 'https://gateway.example.org:10000';
  assert.throws(() => buildGateway({ ...local.config, origin }), /separate production/);
  const unmarked = { ...local.config, environment: undefined, origin };
  assert.throws(() => buildGateway(unmarked), /local-test key/);
  assert.throws(() => productionConfig(origin, { ...sample, services: local.config.services }), /OAuth-only/);
});

test('production setup generates private credentials with no test key and never overwrites a directory', t => {
  const parent = mkdtempSync(join(tmpdir(), 'mcp-gateway-test-'));
  const directory = join(parent, 'config');
  t.after(() => {
    for (const file of ['bootstrap.json', 'config.json']) {
      const target = join(directory, file);
      if (statSync(target, { throwIfNoEntry: false })) unlinkSync(target);
    }
    if (statSync(directory, { throwIfNoEntry: false })) rmdirSync(directory);
    rmdirSync(parent);
  });
  saveConfig(production, directory);
  const read = file => JSON.parse(readFileSync(join(directory, file), 'utf8'));
  assert.deepEqual(readdirSync(directory).sort(), ['bootstrap.json', 'config.json']);
  const config = read('config.json');
  const bootstrap = read('bootstrap.json');
  assert.equal(config.environment, 'production');
  assert.equal(config.services.library.apiKeyHashes, undefined);
  assert.equal(bootstrap.localTestApiKey, undefined);
  assert.ok(config.oauthClients[0].secret === bootstrap.oauthClientSecrets['example-client']);
  assert.ok(!JSON.stringify(config).includes(bootstrap.password));
  if (process.platform !== 'win32') {
    assert.equal(statSync(directory).mode & 0o777, 0o700);
    for (const file of readdirSync(directory)) assert.equal(statSync(join(directory, file)).mode & 0o777, 0o600);
  }
  assert.throws(() => saveConfig(local, directory), { code: 'EEXIST' });
  assert.equal(read('config.json').environment, 'production');
});

test('Gemini-only production template retains exact HTTPS metadata and isolates registration', async t => {
  const origin = 'https://gateway.example.org:8443';
  const { config, bootstrap } = productionConfig(origin, gemini);
  assert.deepEqual(config.oauthClients, []);
  assert.deepEqual(bootstrap.oauthClientSecrets, {});
  const call = await fixture(t, config);
  for (const name of ['oauth-authorization-server', 'openid-configuration']) {
    const response = await call('/.well-known/' + name);
    assert.equal(response.json().registration_endpoint, origin + '/register');
    assert.equal(response.json().authorization_endpoint, origin + '/auth');
    assert.equal(response.json().token_endpoint, origin + '/token');
  }
  const body = { redirect_uris: gemini.geminiRegistration.redirectUris };
  const registration = await call('/register', { method: 'POST', body });
  assert.equal(registration.status, 201);
  assert.equal(registration.json().scope, 'library:read');
  assert.equal((await call('/mcp/library', { method: 'POST' })).status, 401);
  assert.equal((await call('/mcp/library-key', { method: 'POST' })).status, 404);
});

test('Gemini registration requires an explicit, unambiguous production callback policy', () => {
  const origin = 'https://gateway.example.org';
  const profile = { services: ['library'], googleProductionCallbacks: true };
  const setup = changes => productionConfig(origin, { ...gemini, geminiRegistration: { ...profile, ...changes } });
  assert.deepEqual(setup({}).config.geminiRegistration, profile);
  assert.throws(() => setup({ redirectUris: gemini.geminiRegistration.redirectUris }), /googleProductionCallbacks/);
  for (const googleProductionCallbacks of ['true', null, 1, false, undefined]) {
    assert.throws(() => setup({ googleProductionCallbacks }), /googleProductionCallbacks|exact Google HTTPS callbacks/);
  }
});

test('Gemini registration requires a complete, distinct OAuth profile and explicit callback IDs', () => {
  const origin = 'https://gateway.example.org';
  const change = fields => productionConfig(origin, { ...gemini, geminiRegistration: { ...gemini.geminiRegistration, ...fields } });
  const callback = gemini.geminiRegistration.redirectUris[0];
  for (const redirectUris of [
    [], [callback, callback], ['https://client.example.org/callback'],
    ['http://oauth-redirect.googleusercontent.com/r/example-client'],
    ['https://oauth-redirect.googleusercontent.com/r/*'], ['https://oauth-redirect.googleusercontent.com/r/'],
    ['https://oauth-redirect.googleusercontent.com/w/example-client'],
    [callback + '#section'], [callback + '?callback=example']
  ]) assert.throws(() => change({ redirectUris }), /exact Google HTTPS callbacks/);
  for (const services of [null, [], ['library', 'library'], ['example'], 'library']) {
    assert.throws(() => change({ services }), /distinct OAuth services/);
  }
  assert.throws(() => change({ enabled: true }), /Invalid geminiRegistration/);
  assert.throws(() => productionConfig(origin, {
    services: { library: { ...gemini.services.library, auth: ['apiKey'], apiKeyHashes: { example: 'a'.repeat(64) } } },
    geminiRegistration: gemini.geminiRegistration
  }), /OAuth services/);
  assert.throws(() => productionConfig(origin, {
    services: { ...gemini.services, other: gemini.services.library },
    geminiRegistration: { ...gemini.geminiRegistration, services: ['library', 'other'] }
  }), /distinct service scopes/);
  const redirectUris = ['', '-sandbox', '-test'].flatMap(suffix => ['a', 'r'].map(prefix =>
    'https://oauth-redirect' + suffix + '.googleusercontent.com/' + prefix + '/example-client'));
  assert.deepEqual(change({ redirectUris }).config.geminiRegistration.redirectUris, redirectUris);
});

test('DCR setup preserves implicit service selection and rejects ambiguous or missing OAuth targets', () => {
  const origin = 'https://gateway.example.org';
  const services = { ...gemini.services, ...speech.services };
  const profiles = { geminiRegistration: { googleProductionCallbacks: true }, chatgptRegistration: {}, claudeRegistration: {} };
  const { config } = productionConfig(origin, { services, ...profiles });
  for (const [key, profile] of Object.entries(profiles)) assert.deepEqual(config[key], profile);
  assert.throws(() => productionConfig(origin, {
    services: { ...services, other: services.library }, ...profiles
  }), /distinct service scopes/);
  assert.throws(() => productionConfig(origin, {
    services, chatgptRegistration: { services: ['speech'] }
  }), /each assigned/);
  assert.throws(() => productionConfig(origin, { services }), /Supply clients/);
});

test('ChatGPT DCR production setup is opt-in and exposes discovery only for authorized services', async t => {
  const origin = 'https://gateway.example.org';
  const chatgptRegistration = { services: ['speech'] };
  const setup = profile => productionConfig(origin, { services: speech.services, chatgptRegistration: profile });
  for (const profile of [null, true, { services: null }, { services: [] }, { services: ['library'] },
    { services: ['speech', 'speech'] }, { ...chatgptRegistration, redirectUris: ['https://example.org/'] }]) {
    assert.throws(() => setup(profile), /chatgptRegistration/);
  }
  const { config, bootstrap } = setup(chatgptRegistration);
  assert.deepEqual(config.chatgptRegistration, chatgptRegistration);
  assert.deepEqual(bootstrap.oauthClientSecrets, {});
  assert.equal(config.geminiRegistration, undefined);
  const call = await fixture(t, config);
  for (const name of ['oauth-authorization-server', 'openid-configuration']) {
    const meta = (await call('/.well-known/' + name)).json();
    assert.equal(meta.issuer, origin);
    assert.equal(meta.registration_endpoint, origin + '/register');
    assert.equal(meta.authorization_response_iss_parameter_supported, true);
    assert.notEqual(meta.client_id_metadata_document_supported, true);
    assert.deepEqual(meta.scopes_supported.sort(), ['offline_access', 'openid', 'speech:send']);
  }
  assert.equal((await call('/register', { method: 'POST', body: { redirect_uris: gemini.geminiRegistration.redirectUris } })).status, 400);
  const result = await call('/register', { method: 'POST', body: {
    redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect'], token_endpoint_auth_method: 'client_secret_post'
  } });
  assert.equal(result.status, 201);
  assert.equal((await call('/mcp/speech', { method: 'POST', key: result.json().client_secret })).status, 401);
  const both = productionConfig(origin, {
    ...gemini, services: { ...gemini.services, ...speech.services }, chatgptRegistration
  });
  assert.deepEqual(both.config.geminiRegistration, gemini.geminiRegistration);
  assert.deepEqual(both.config.chatgptRegistration, chatgptRegistration);
});

test('Claude production profile accepts OAuth service IDs only', async t => {
  const origin = 'https://gateway.example.org';
  const profile = { services: ['speech'] };
  const setup = claudeRegistration => productionConfig(origin, { services: speech.services, claudeRegistration });
  for (const fields of [null, { services: null }, { services: [] }, { services: ['unknown'] }, { ...profile, redirectUris: ['https://example.org/'] }]) {
    assert.throws(() => setup(fields), /claudeRegistration/);
  }
  const { config } = setup(profile);
  assert.deepEqual(config.claudeRegistration, profile);
  const call = await fixture(t, config);
  assert.equal((await call('/.well-known/oauth-authorization-server')).json().registration_endpoint, origin + '/register');
  const result = await call('/register', { method: 'POST', body: {
    redirect_uris: ['https://claude.ai/api/mcp/auth_callback'], token_endpoint_auth_method: 'client_secret_basic'
  } });
  assert.equal(result.status, 201);
  assert.equal((await call('/mcp/speech', { method: 'POST', key: result.json().client_secret })).status, 401);
});
