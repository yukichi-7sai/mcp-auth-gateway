import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import { specTypeSchemas } from '@modelcontextprotocol/server';
import legacy from '../config/legacy.json' with { type: 'json' };

export const idRE = /^[a-z][a-z0-9-]{0,47}$/;
const toolRE = /^[a-zA-Z0-9_.-]{1,128}$/;
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const nonempty = value => typeof value === 'string' && value.trim().length > 0;

export function gatewayOrigin(config) {
  const origin = new URL(config.origin);
  const local = origin.protocol === 'http:' && origin.hostname === '127.0.0.1';
  if (origin.origin !== config.origin || (!local && origin.protocol !== 'https:')) {
    throw new Error('Use an exact HTTPS origin (or HTTP 127.0.0.1 for development)');
  }
  if (config.environment !== undefined && config.environment !== (local ? 'local' : 'production')) {
    throw new Error('Use a separate production config for HTTPS and a local config for HTTP');
  }
  return { origin, local };
}

// Array-based configurations are resolved exclusively against the original closed allowlists.
function expandLegacy(id, entry) {
  const template = legacy[id];
  const names = entry.tools;
  if (!Object.hasOwn(legacy, id) || !names.length || new Set(names).size !== names.length ||
      names.some(name => typeof name !== 'string' || !Object.hasOwn(template.tools, name))) {
    throw new Error('Unknown legacy tool allowlist. Use a tools object to define a new service');
  }
  checkFields(entry, ['upstream', 'tools', 'apiKeyHashes', ...(template.fixedFields ?? [])], id);
  const fixedArguments = {};
  for (const field of template.fixedFields ?? []) {
    if (!Object.hasOwn(entry, field)) continue;
    if (!nonempty(entry[field])) throw new Error('Invalid fixed argument: ' + field);
    fixedArguments[field] = entry[field];
  }
  const auth = template.auth.filter(method => method !== 'apiKey' || Object.keys(entry.apiKeyHashes ?? {}).length);
  return {
    upstream: entry.upstream, apiKeyHashes: entry.apiKeyHashes, auth,
    scope: template.scope, label: template.label, limits: template.limits,
    tools: Object.fromEntries(names.map(name => {
      const tool = structuredClone(template.tools[name]);
      for (const field of Object.keys(fixedArguments)) delete tool.inputSchema.properties[field];
      return [name, { ...tool, fixedArguments }];
    }))
  };
}

function checkFields(value, allowed, where) {
  if (!record(value) || Object.keys(value).some(key => !allowed.includes(key))) {
    throw new Error('Invalid or unknown settings in ' + where);
  }
}

function compileTool(name, tool, ajv) {
  checkFields(tool, ['description', 'inputSchema', 'annotations', 'fixedArguments', 'upstreamTool', 'successResult'], 'tools.' + name);
  const { description, inputSchema, fixedArguments = {}, upstreamTool = name } = tool;
  if (!toolRE.test(name) || typeof upstreamTool !== 'string' || !toolRE.test(upstreamTool) || !nonempty(description)) {
    throw new Error('Invalid tool name or description: ' + name);
  }
  if (!record(inputSchema) || inputSchema.type !== 'object' || !record(inputSchema.properties) ||
      inputSchema.additionalProperties !== false || !record(fixedArguments)) {
    throw new Error('Tools require a closed object inputSchema and object fixedArguments: ' + name);
  }
  const fixedNames = Object.keys(fixedArguments);
  if (fixedNames.some(key => Object.hasOwn(inputSchema.properties, key))) {
    throw new Error('Fixed arguments must not be exposed in inputSchema: ' + name);
  }
  const validate = ajv.compile(inputSchema);
  const published = { name, description, inputSchema };
  if (tool.annotations !== undefined) published.annotations = specTypeSchemas.ToolAnnotations.parse(tool.annotations);
  const successResult = tool.successResult === undefined ? undefined : specTypeSchemas.CallToolResult.parse(tool.successResult);
  if (successResult?.isError) throw new Error('successResult cannot be an error');
  return {
    published, upstreamTool, successResult,
    argumentsFor(args) {
      if (!record(args) || fixedNames.some(key => Object.hasOwn(args, key)) || !validate(args)) return null;
      return { ...args, ...fixedArguments };
    }
  };
}

const defaultLimits = { requestsPerMinute: 240, callsPerMinute: 30, minIntervalMs: 0, maxConcurrent: 2 };

function readLimits(limits = {}) {
  checkFields(limits, Object.keys(defaultLimits), 'limits');
  const result = { ...defaultLimits, ...limits };
  for (const [key, value] of Object.entries(result)) {
    if (value === null && key !== 'minIntervalMs') continue;
    if (!Number.isSafeInteger(value) || value < (key === 'minIntervalMs' ? 0 : 1)) {
      throw new Error('Invalid limit: ' + key);
    }
  }
  return result;
}

export function readServices(config, origin, local) {
  if (!record(config.services) || !Object.keys(config.services).length) {
    throw new Error('Configure at least one allowed service');
  }
  const ajv = new Ajv2020({ ownProperties: true, addUsedSchema: false, strict: true });
  addFormats(ajv);
  const resources = new Map();
  for (const [id, raw] of Object.entries(config.services)) {
    if (!idRE.test(id) || id.endsWith('-key') || !record(raw)) throw new Error('Invalid service id or entry: ' + id);
    if (typeof raw.upstream !== 'string' || !URL.canParse(raw.upstream)) throw new Error('Invalid upstream URL: ' + id);
    const upstream = new URL(raw.upstream);
    if (upstream.protocol !== 'http:' || upstream.hostname !== '127.0.0.1' || !upstream.port ||
        upstream.username || upstream.password || upstream.search || upstream.hash ||
        upstream.origin === origin.origin || Number(upstream.port) === config.port) {
      throw new Error('Upstream must be a separate loopback HTTP MCP endpoint');
    }
    const entry = Array.isArray(raw.tools) ? expandLegacy(id, raw) : raw;
    checkFields(entry, ['label', 'scope', 'upstream', 'tools', 'auth', 'apiKeyHashes', 'limits'], id);
    const { auth = ['oauth'], label = id, scope = 'mcp:' + id, apiKeyHashes = {} } = entry;
    if (!nonempty(label) || typeof scope !== 'string' || !/^[a-zA-Z0-9:_./-]{1,128}$/.test(scope) ||
        ['openid', 'offline_access'].includes(scope)) throw new Error('Invalid service label or scope: ' + id);
    if (!Array.isArray(auth) || !auth.length || new Set(auth).size !== auth.length ||
        auth.some(method => !['oauth', 'apiKey'].includes(method))) throw new Error('Invalid auth: ' + id);
    if (!record(apiKeyHashes) || auth.includes('apiKey') !== (Object.keys(apiKeyHashes).length > 0)) {
      throw new Error('Fixed keys require both apiKey auth and apiKeyHashes: ' + id);
    }
    const keys = Object.entries(apiKeyHashes);
    for (const [key, hash] of keys) {
      if (!idRE.test(key) || typeof hash !== 'string' || !/^[a-f0-9]{64}$/.test(hash)) throw new Error('Invalid key hashes');
      if (!local && key === 'local-test') throw new Error('The local-test key is only valid for local development');
    }
    if (!record(entry.tools) || !Object.keys(entry.tools).length) throw new Error('Missing tool allowlist: ' + id);
    const tools = new Map(Object.entries(entry.tools).map(([name, tool]) => [name, compileTool(name, tool, ajv)]));
    const path = '/mcp/' + id;
    resources.set(id, {
      id, label, scope, path, uri: origin.origin + path, entry, tools, keys,
      oauth: auth.includes('oauth'), limits: readLimits(entry.limits)
    });
  }
  return resources;
}
