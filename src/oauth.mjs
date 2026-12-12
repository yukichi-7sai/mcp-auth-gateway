import { createHmac, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import Provider, { errors as oauthErrors } from 'oidc-provider';
import { sqliteAdapter } from './store.mjs';
import { registrationPolicies, dynamicRegistry } from './registration.mjs';
import { idRE } from './services.mjs';
import { checkRate, fail, perMinute, readBody, same } from './http.mjs';

const owner = 'owner';
const derive = promisify(scrypt);
const escapeHTML = value => String(value).replace(/[&<>"']/g, ch => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
})[ch]);

const discoveries = new Set(['/.well-known/openid-configuration', '/.well-known/oauth-authorization-server']);

function readClients(entries, resources, local) {
  const grants = new Map();
  const clients = entries.map(entry => {
    if (typeof entry.id !== 'string' || !idRE.test(entry.id) || grants.has(entry.id) ||
        typeof entry.secret !== 'string' || !/^[A-Za-z0-9_-]{32,128}$/.test(entry.secret) ||
        !Array.isArray(entry.services) || !entry.services.length || entry.services.some(id => !resources.get(id)?.oauth) ||
        !Array.isArray(entry.redirectUris) || !entry.redirectUris.length) {
      throw new Error('Invalid pre-registered OAuth client');
    }
    for (const value of entry.redirectUris) {
      const u = new URL(value);
      if (typeof value !== 'string' || /[\s*#]/.test(value) || u.username || u.password ||
          !/^[a-z0-9.\[\]:-]+$/i.test(u.host) ||
          !(u.protocol === 'https:' || (local && u.protocol === 'http:' && u.hostname === '127.0.0.1'))) {
        throw new Error('Register exact HTTPS redirect URIs outside local testing');
      }
    }
    grants.set(entry.id, new Set(entry.services));
    return {
      client_id: entry.id, client_name: entry.name || entry.id, client_secret: entry.secret,
      redirect_uris: entry.redirectUris, grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'], token_endpoint_auth_method: 'client_secret_post'
    };
  });
  return { clients, scoped: (id, r) => !!r && grants.get(id)?.has(r.id) };
}

function approvalPage(res, client, resource, login, nonce, callback, platform) {
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Referrer-Policy': 'strict-origin',
    'Content-Security-Policy': "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
  });
  const permissions = resource.entry.toolMode === 'all'
    ? ['上流のすべてのツール（今後追加されるものを含む）'] : [...resource.tools.keys()];
  if (resource.entry.skills) permissions.push('スキルとそのファイルの読み取り');
  const controls = login
    ? '<label>管理者パスワード <input type="password" name="password" required autocomplete="current-password"></label> <button name="decision" value="login">ログイン</button>'
    : '<button name="decision" value="allow">許可</button> <button name="decision" value="deny">拒否</button>';
  res.end('<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' +
    '<title>MCP アクセス許可</title><h1>' + (login ? '管理者ログイン' : 'アクセスの確認') + '</h1>' +
    (platform ? '<p>自動登録（' + escapeHTML(platform) + ' 用）。申告名は未確認です。登録だけでは接続元を確認できません。自分で開始した接続か、戻り先と対象を確認してください。</p>'
      : '<p>手動登録</p>') +
    '<p><bdi>' + escapeHTML(client.client_name) + '</bdi> → ' + escapeHTML(resource.label) + '</p>' +
    '<p>クライアント ID: <code>' + escapeHTML(client.client_id) + '</code></p>' +
    '<p>戻り先: <code>' + escapeHTML(callback) + '</code></p>' +
    '<p>対象: <code>' + escapeHTML(resource.uri) + '</code></p>' +
    '<p>' + escapeHTML(resource.scope) + '</p>' +
    (login ? '' : '<ul>' + permissions.map(name => '<li>' + escapeHTML(name) + '</li>').join('') + '</ul>') +
    '<form method="post"><input type="hidden" name="nonce" value="' + nonce + '">' + controls + '</form></html>');
}

// Finish the form navigation here. Chromium can apply form-action to the
// entire 303 chain, including the later OAuth callback on another origin.
function resumePage(res, origin, uid, returnTo) {
  const path = '/auth/' + uid;
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(uid) || returnTo !== origin.origin + path) {
    fail(400, 'Invalid authorization resume URL');
  }
  const target = escapeHTML(path);
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
  });
  res.end('<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' +
    '<title>認可手続きを続ける</title><meta http-equiv="refresh" content="0;url=' + target + '">' +
    '<p>自動で移動しない場合は、<a href="' + target + '">こちらから手続きを続けてください</a>。</p></html>');
}

export function buildOAuth(config, { db, resources, origin, local }) {
  if (!/^[a-f0-9]{64}$/i.test(config.cookieKey ?? '') ||
      !/^[a-f0-9]{32}:[a-f0-9]{128}$/i.test(config.passwordHash ?? '')) {
    throw new Error('Missing or invalid local administrator credentials');
  }
  const { clients, scoped: manual } = readClients(config.oauthClients ?? [], resources, local);
  const registry = dynamicRegistry(db, registrationPolicies(config, resources));
  function scoped(id, resource, approved = false) {
    if (manual(id, resource)) return true;
    const dynamic = registry?.find(id);
    return !!(resource && dynamic && (!approved || dynamic.approved) && dynamic.scopes.includes(resource.scope) &&
      dynamic.services.includes(resource.id));
  }
  const urls = new Map([...resources.values()].filter(r => r.oauth).map(r => [r.uri, r]));
  const chooseResource = (ctx, client) => {
    const allowed = [...urls.values()].filter(r => scoped(client.clientId, r));
    const requested = String(ctx.oidc.params?.scope ?? '').split(' ');
    const matching = allowed.filter(r => requested.includes(r.scope));
    return (matching.length === 1 ? matching[0] : allowed.length === 1 ? allowed[0] : undefined)?.uri;
  };
  const provider = new Provider(origin.origin, {
    ...(db ? { adapter: sqliteAdapter(db, registry) } : {}),
    clients, ...(config.jwks ? { jwks: config.jwks } : {}), cookies: { keys: [config.cookieKey] },
    interactions: { url: (_ctx, interaction) => '/approve/' + interaction.uid },
    responseTypes: ['code'],
    clientAuthMethods: ['client_secret_basic', 'client_secret_post'],
    async renderError(ctx) {
      ctx.type = 'text/plain';
      ctx.body = 'Authorization failed. Check the registered client and redirect URI.';
    },
    features: {
      devInteractions: { enabled: false },
      pushedAuthorizationRequests: { enabled: false },
      userinfo: { enabled: false },
      rpInitiatedLogout: { enabled: false },
      registration: { enabled: false },
      resourceIndicators: {
        enabled: true, defaultResource: chooseResource, useGrantedResource: () => true,
        getResourceServerInfo(ctx, target, client) {
          const r = urls.get(target);
          if (!scoped(client.clientId, r)) throw new oauthErrors.InvalidTarget();
          const dynamic = registry?.find(client.clientId);
          if (dynamic) {
            const { resource, scope } = ctx.oidc.params;
            if (Array.isArray(resource)) throw new oauthErrors.InvalidTarget();
            // An OAuth authorization always covers one service. A scope in
            // registration metadata only narrows the permitted choices.
            if (scope !== undefined) {
              const requested = scope.split(' ');
              if (!requested.includes(r.scope) || requested.some(s => !dynamic.scopes.includes(s) ||
                  ![r.scope, 'openid', 'offline_access'].includes(s))) {
                throw new oauthErrors.InvalidScope('Choose one registered service scope');
              }
            }
          }
          return { scope: r.scope, audience: r.uri, accessTokenTTL: 600, accessTokenFormat: 'opaque' };
        }
      }
    },
    scopes: ['openid', 'offline_access'],
    pkce: { required: () => true },
    ttl: { AccessToken: 600, IdToken: 3600, RefreshToken: 86_400, Interaction: 300, Session: 3600, Grant: 30 * 86_400 },
    issueRefreshToken: async (_ctx, client) => client.grantTypeAllowed('refresh_token'),
    rotateRefreshToken: true,
    clientBasedCORS: () => false,
    async findAccount(_ctx, id) {
      if (id === owner) return { accountId: owner, async claims() { return { sub: owner }; } };
    }
  });
  // Only the normalized forwarding headers supplied by the loopback listener are visible to Koa.
  provider.proxy = !local;
  provider.use(async (ctx, next) => {
    await next();
    if (discoveries.has(ctx.path) && ctx.status === 200 && ctx.body?.issuer === origin.origin) {
      if (registry) ctx.body.registration_endpoint = origin.origin + '/register';
      // Resource scopes belong to their own audiences, not to the OpenID grant.
      ctx.body.scopes_supported = [...new Set([...ctx.body.scopes_supported, ...[...urls.values()].map(r => r.scope)])];
    }
  });

  const loginAttempt = perMinute(8);
  async function approval(req, res, path) {
    const details = await provider.interactionDetails(req, res);
    if (path !== '/approve/' + details.uid) fail(404, 'Not found');
    const dynamic = registry?.find(details.params.client_id);
    const client = dynamic?.metadata ?? clients.find(c => c.client_id === details.params.client_id);
    const callback = details.params.redirect_uri;
    if (!client || !client.redirect_uris.includes(callback)) fail(403, 'Client or callback not allowed');
    const target = details.params.resource || chooseResource({ oidc: { params: details.params } }, { clientId: client.client_id });
    const r = urls.get(target);
    if (!scoped(client.client_id, r)) fail(403, 'Service not allowed');
    if (dynamic && !String(details.params.scope ?? '').split(' ').includes(r.scope)) {
      fail(403, 'Service scope required');
    }
    const prompt = details.prompt.name;
    const nonce = createHmac('sha256', config.cookieKey).update(details.uid + ':' + prompt).digest('hex');
    if (req.method === 'GET') {
      if (prompt !== 'login' && prompt !== 'consent') fail(400, 'Unsupported authorization step');
      return approvalPage(res, client, r, prompt === 'login', nonce, callback, dynamic?.platform);
    }
    if (req.method !== 'POST') fail(405, 'Method not allowed');
    if (req.headers.origin !== origin.origin ||
        req.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/x-www-form-urlencoded') {
      fail(403, 'Invalid approval request');
    }
    const form = new URLSearchParams(await readBody(req, 4096));
    if (!same(form.get('nonce'), nonce)) fail(403, 'Invalid approval request');
    async function finish(result, options) {
      const returnTo = await provider.interactionResult(req, res, result, options);
      return resumePage(res, origin, details.uid, returnTo);
    }
    const decision = form.get('decision');
    if (prompt === 'login' && decision === 'login') {
      checkRate(loginAttempt);
      const [salt, expected] = config.passwordHash.split(':');
      const value = await derive(form.get('password') ?? '', Buffer.from(salt, 'hex'), 64);
      if (!timingSafeEqual(value, Buffer.from(expected, 'hex'))) fail(403, 'Login failed');
      return finish({ login: { accountId: owner } }, { mergeWithLastSubmission: false });
    }
    if (prompt !== 'consent' || details.session?.accountId !== owner) fail(403, 'Invalid authorization state');
    if (decision === 'deny') {
      return finish({ error: 'access_denied', error_description: 'Denied by owner' }, { mergeWithLastSubmission: false });
    }
    if (decision !== 'allow') fail(400, 'Invalid decision');
    const grant = details.grantId ? await provider.Grant.find(details.grantId)
      : new provider.Grant({ accountId: owner, clientId: client.client_id });
    if (!grant) fail(403, 'Invalid authorization grant');
    const { missingOIDCScope = [] } = details.prompt.details;
    if (missingOIDCScope.length) grant.addOIDCScope(missingOIDCScope.filter(s => ['openid', 'offline_access'].includes(s)).join(' '));
    if (dynamic && !registry.approve(client.client_id)) fail(403, 'Registration expired');
    grant.addResourceScope(r.uri, r.scope);
    return finish({ consent: { grantId: await grant.save() } });
  }

  async function authorize(raw, r) {
    const token = await provider.AccessToken.find(raw);
    if (!token || token.accountId !== owner || token.aud !== r.uri || !scoped(token.clientId, r, true)) return 401;
    return String(token.scope ?? '').split(' ').includes(r.scope) ? 200 : 403;
  }

  const register = registry && ((req, res) => registry.register(req, res, provider));
  return { callback: provider.callback(), approval, authorize, discoveries, register };
}
