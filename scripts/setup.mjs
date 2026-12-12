import { generateKeyPairSync, randomBytes, scryptSync, createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { homedir } from 'node:os';
import { DatabaseSync } from 'node:sqlite';
import { buildGateway } from '../src/gateway.mjs';
import { registrationPolicies } from '../src/registration.mjs';
import { readServices } from '../src/services.mjs';
import { outsideProject } from '../src/private-path.mjs';
import localTemplate from '../examples/speech.json' with { type: 'json' };

const randomSecret = () => randomBytes(32).toString('base64url');

function credentials() {
  const password = randomSecret();
  const salt = randomBytes(16);
  const jwk = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ format: 'jwk' });
  Object.assign(jwk, { kid: randomBytes(12).toString('hex'), alg: 'RS256', use: 'sig' });
  return {
    config: {
      cookieKey: randomBytes(32).toString('hex'),
      passwordHash: salt.toString('hex') + ':' + scryptSync(password, salt, 64).toString('hex'),
      jwks: { keys: [jwk] }
    },
    bootstrap: { password }
  };
}

export function localConfig() {
  const { config, bootstrap } = credentials();
  const { services } = structuredClone(localTemplate);
  const [service] = Object.values(services);
  bootstrap.localTestApiKey = randomSecret();
  service.auth = ['oauth', 'apiKey'];
  service.apiKeyHashes = { 'local-test': createHash('sha256').update(bootstrap.localTestApiKey).digest('hex') };
  Object.assign(config, {
    environment: 'local', origin: 'http://127.0.0.1:18873', port: 18873, services, oauthClients: []
  });
  return { config, bootstrap };
}

export function productionConfig(origin, template) {
  const { port = 18873, services, oauthClients = [], geminiRegistration, chatgptRegistration, claudeRegistration } = template;
  if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('Invalid local listen port');
  const profiles = geminiRegistration === undefined && chatgptRegistration === undefined && claudeRegistration === undefined
    ? [] : registrationPolicies(template, readServices({ port, services }, new URL(origin), false));
  if (!Array.isArray(oauthClients) || (!oauthClients.length && !profiles.length) ||
      oauthClients.some(c => Object.hasOwn(c, 'secret'))) {
    throw new Error('Supply clients without secrets or a dynamic registration profile');
  }
  // Validate coverage against the resolved profiles; preserve the omitted
  // services field in config.json so later OAuth entries follow the same rule.
  const dynamicTargets = new Set(profiles.flatMap(profile => profile.services));
  for (const [id, service] of Object.entries(services ?? {})) {
    if (service.apiKeyHashes !== undefined || service.auth?.includes('apiKey') ||
        (!oauthClients.some(client => client.services?.includes(id)) && !dynamicTargets.has(id))) {
      throw new Error('Production setup expects OAuth-only services, each assigned to a client');
    }
  }
  const { config, bootstrap } = credentials();
  const clients = oauthClients.map(client => ({ ...client, secret: randomSecret() }));
  bootstrap.oauthClientSecrets = Object.fromEntries(clients.map(c => [c.id, c.secret]));
  Object.assign(config, { environment: 'production', origin, port, services, oauthClients: clients });
  if (geminiRegistration !== undefined) config.geminiRegistration = geminiRegistration;
  if (chatgptRegistration !== undefined) config.chatgptRegistration = chatgptRegistration;
  if (claudeRegistration !== undefined) config.claudeRegistration = claudeRegistration;
  return { config, bootstrap };
}

export function saveConfig({ config, bootstrap }, directory) {
  process.umask(0o077);
  const name = config.environment === 'local' ? 'mcp-auth-gateway' : 'mcp-auth-gateway-production';
  const dir = resolve(directory ?? join(homedir(), '.config', name));
  // Validate using an in-memory store before creating any persistent state. Never listen here.
  const db = new DatabaseSync(':memory:');
  try { buildGateway(config, { db }); } finally { db.close(); }
  mkdirSync(dirname(dir), { recursive: true, mode: 0o700 });
  outsideProject(dirname(dir));
  mkdirSync(dir, { mode: 0o700 });
  outsideProject(dir);
  for (const [file, data] of [['config.json', config], ['bootstrap.json', bootstrap]]) {
    writeFileSync(join(dir, file), JSON.stringify(data, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
  }
  console.log('Created private ' + config.environment + ' configuration and bootstrap credentials.');
}
