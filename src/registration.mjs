import { randomBytes } from 'node:crypto';
import { checkRate, fail, perMinute, readBody, send, sha } from './http.mjs';

// Only single, literal callback identifiers on the documented Google hosts.
// Production bootstrap relaxes admission only, never the per-client URI match.
const callback = /^https:\/\/oauth-redirect(?:-sandbox|-test)?\.googleusercontent\.com\/[ar]\/[A-Za-z0-9_-][A-Za-z0-9._~-]{0,255}$/;
const validCallback = uri => typeof uri === 'string' && callback.test(uri) && new URL(uri).href === uri;
const fields = new Set([
  'client_name', 'redirect_uris', 'application_type', 'token_endpoint_auth_method',
  'grant_types', 'response_types', 'scope'
]);
const record = value => value && typeof value === 'object' && !Array.isArray(value);
const unique = values => Array.isArray(values) && values.length > 0 && new Set(values).size === values.length;
const now = () => Math.floor(Date.now() / 1000);
const pendingLifetime = 15 * 60;
const lifetime = 30 * 86400;

const claudeCallback = 'https://claude.ai/api/mcp/auth_callback';
const chatgptCallback = 'https://chatgpt.com/connector_platform_oauth_redirect';

function policyFor(key, platform, serviceIds, resources, callbacks, acceptsCallbacks) {
  // Omission expands the choices for consent, never the grant itself.
  const services = serviceIds === undefined
    ? [...resources.values()].filter(r => r.oauth).map(r => r.id)
    : serviceIds;
  if (!unique(services) || services.some(id => !resources.get(id)?.oauth)) {
    throw new Error('Specify distinct OAuth services in ' + key + '.services');
  }
  const targets = services.map(id => resources.get(id));
  const scopes = targets.map(r => r.scope);
  if (!unique(scopes)) throw new Error('Use distinct service scopes for ' + key);
  // Keep the existing Gemini fingerprint byte for byte. Callback sets for the
  // platforms are disjoint; changes only invalidate the affected profile.
  const fingerprint = sha(JSON.stringify([callbacks, targets.map(r => [
    r.uri, r.scope, r.entry.upstream, r.entry.toolMode, r.entry.tools, r.entry.skills,
    // Bind consent to the file path while allowing in-place token rotation.
    ...(r.entry.upstreamBearerTokenFile === undefined ? [] : [r.entry.upstreamBearerTokenFile])
  ])])).toString('hex');
  return { platform, services, acceptsCallbacks, scopes, fingerprint };
}

function geminiPolicy(profile, resources) {
  if (profile === undefined) return undefined;
  if (!record(profile) || Object.keys(profile).some(key => !['redirectUris', 'googleProductionCallbacks', 'services'].includes(key))) {
    throw new Error('Invalid geminiRegistration profile');
  }
  const { redirectUris, googleProductionCallbacks = false, services } = profile;
  if (typeof googleProductionCallbacks !== 'boolean' || (googleProductionCallbacks && Object.hasOwn(profile, 'redirectUris'))) {
    throw new Error('Set googleProductionCallbacks to true only instead of redirectUris');
  }
  if (!googleProductionCallbacks &&
      (!unique(redirectUris) || redirectUris.length > 12 || !redirectUris.every(validCallback))) {
    throw new Error('Specify unique, exact Google HTTPS callbacks in geminiRegistration.redirectUris');
  }
  const callbacks = googleProductionCallbacks ? 'googleProductionCallbacks' : redirectUris;
  function acceptsCallbacks(uris) {
    if (!unique(uris)) return false;
    if (!googleProductionCallbacks) return uris.every(uri => redirectUris.includes(uri));
    return uris.length === 1 && validCallback(uris[0]) &&
      uris[0].startsWith('https://oauth-redirect.googleusercontent.com/');
  }
  return policyFor('geminiRegistration', 'Gemini', services, resources, callbacks, acceptsCallbacks);
}

function fixedPolicy(profile, resources, key, platform, uri) {
  if (profile === undefined) return undefined;
  if (!record(profile) || Object.keys(profile).some(field => field !== 'services')) {
    throw new Error('Invalid ' + key + ' profile');
  }
  return policyFor(key, platform, profile.services, resources, [uri],
    uris => Array.isArray(uris) && uris.length === 1 && uris[0] === uri);
}

export function registrationPolicies(config, resources) {
  return [
    geminiPolicy(config.geminiRegistration, resources),
    fixedPolicy(config.chatgptRegistration, resources, 'chatgptRegistration', 'ChatGPT', chatgptCallback),
    fixedPolicy(config.claudeRegistration, resources, 'claudeRegistration', 'Claude', claudeCallback)
  ].filter(Boolean);
}

function registrationMetadata(body, policies) {
  if (!record(body) || Object.keys(body).some(key => !fields.has(key))) return undefined;
  const {
    client_name = 'OAuth client', application_type = 'web', redirect_uris,
    token_endpoint_auth_method = 'client_secret_basic', grant_types = ['authorization_code'],
    response_types = ['code'], scope
  } = body;
  // Only redirect URIs, never a self-asserted name, select the registration policy.
  const policy = policies.find(item => item.acceptsCallbacks(redirect_uris));
  if (!policy) return { error: 'invalid_redirect_uri' };
  if (typeof client_name !== 'string' || !client_name.trim() || client_name.length > 100 ||
      /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(client_name) || application_type !== 'web' ||
      !['client_secret_basic', 'client_secret_post'].includes(token_endpoint_auth_method) ||
      !unique(response_types) || response_types.length !== 1 || response_types[0] !== 'code' ||
      !unique(grant_types) || !grant_types.includes('authorization_code') ||
      grant_types.some(g => !['authorization_code', 'refresh_token'].includes(g))) return undefined;
  const supported = [...policy.scopes];
  // Permit advertised OIDC scopes when fixed-callback clients omit DCR scope.
  if (policy.platform === 'ChatGPT' || policy.platform === 'Claude') supported.push('openid');
  if (grant_types.includes('refresh_token')) supported.push('offline_access');
  const scopes = scope === undefined ? supported : typeof scope === 'string' && scope.split(' ');
  if (!unique(scopes) || !scopes.some(s => policy.scopes.includes(s)) ||
      scopes.some(s => s !== 'openid' && !supported.includes(s))) return undefined;
  const issued = now();
  return {
    scopes, fingerprint: policy.fingerprint,
    // The underscore is outside the static ID grammar: an operator-defined
    // client can never replace or inherit a dynamic client's credentials.
    metadata: {
      client_id: 'dcr_' + randomBytes(24).toString('base64url'),
      client_secret: randomBytes(32).toString('base64url'),
      client_id_issued_at: issued, client_secret_expires_at: issued + lifetime,
      client_name, application_type, redirect_uris, grant_types, response_types, token_endpoint_auth_method
    }
  };
}

export function dynamicRegistry(db, policies) {
  // Retain the on-disk table and IDs so enabling another profile requires
  // no migration and the existing global registration limits still apply.
  if (!policies.length) {
    if (db?.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='gemini_clients'").get()) {
      db.exec('DELETE FROM gemini_clients');
    }
    return undefined;
  }
  if (!db) throw new Error('Dynamic registration requires a SQLite state store');
  db.exec(`
    CREATE TABLE IF NOT EXISTS gemini_clients (
      id TEXT PRIMARY KEY, metadata TEXT NOT NULL, scopes TEXT NOT NULL,
      policy TEXT NOT NULL, expires INTEGER NOT NULL, approved INTEGER NOT NULL
    ) STRICT;
  `);
  const active = new Map(policies.map(policy => [policy.fingerprint, policy]));
  const fingerprints = JSON.stringify([...active.keys()]);
  const prune = db.prepare('DELETE FROM gemini_clients WHERE expires<=? OR policy NOT IN (SELECT value FROM json_each(?))');
  const read = db.prepare('SELECT * FROM gemini_clients WHERE id=? AND expires>?');
  const insert = db.prepare(`
    INSERT INTO gemini_clients (id, metadata, scopes, policy, expires, approved)
      SELECT ?,?,?,?,?,0 WHERE (SELECT count(*) FROM gemini_clients)<32
        AND (SELECT count(*) FROM gemini_clients WHERE approved=0)<8
  `);
  const activate = db.prepare(`
    UPDATE gemini_clients SET approved=1, expires=json_extract(metadata,'$.client_secret_expires_at')
      WHERE id=? AND policy IN (SELECT value FROM json_each(?)) AND expires>?
  `);
  prune.run(now(), fingerprints);
  const attempts = perMinute(10);

  function find(id) {
    if (typeof id !== 'string' || !id.startsWith('dcr_')) return undefined;
    const row = read.get(id, now());
    const policy = active.get(row?.policy);
    return policy && {
      platform: policy.platform, services: policy.services,
      metadata: JSON.parse(row.metadata), scopes: JSON.parse(row.scopes), approved: !!row.approved
    };
  }

  async function register(req, res, provider) {
    checkRate(attempts);
    res.setHeader('Pragma', 'no-cache');
    if (req.method !== 'POST') fail(405, 'Registration requires POST');
    if (req.url !== '/register' || req.headers.authorization !== undefined) fail(400, 'invalid_client_metadata');
    if (req.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json') {
      fail(415, 'Expected application/json');
    }
    const raw = await readBody(req, 4096);
    let body;
    try { body = JSON.parse(raw); } catch { fail(400, 'invalid_client_metadata'); }
    const registration = registrationMetadata(body, policies);
    if (!registration?.metadata) fail(400, registration?.error ?? 'invalid_client_metadata');
    const { metadata, scopes, fingerprint } = registration;
    // Resource scopes are checked by the gateway, not added as OIDC claims.
    try { new provider.Client(metadata); } catch { fail(400, 'invalid_client_metadata'); }
    prune.run(now(), fingerprints);
    const result = insert.run(metadata.client_id, JSON.stringify(metadata), JSON.stringify(scopes),
      fingerprint, metadata.client_id_issued_at + pendingLifetime);
    if (!result.changes) fail(429, 'Registration capacity reached');
    return send(res, 201, { ...metadata, scope: scopes.join(' ') });
  }
  return {
    register, find,
    approve: id => activate.run(id, fingerprints, now()).changes === 1
  };
}
