import { lstatSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { buildGateway } from './gateway.mjs';
import { outsideProject } from './private-path.mjs';

if (!process.env.MCP_GATEWAY_CONFIG) throw new Error('Set MCP_GATEWAY_CONFIG to a private JSON file outside the project');
const configPath = outsideProject(process.env.MCP_GATEWAY_CONFIG);
const file = lstatSync(configPath);
const dir = lstatSync(dirname(configPath));
if (!file.isFile() || (file.mode & 0o077) || (dir.mode & 0o077)) {
  throw new Error('Use a private config directory (0700) and file (0600)');
}
let config;
try {
  config = JSON.parse(readFileSync(configPath, 'utf8'));
} catch {
  throw new Error('Unable to read configuration as JSON');
}
if (!config.jwks?.keys?.length) throw new Error('Configure private signing keys using the setup script');
if (!Number.isInteger(config.port) || config.port < 1024 || config.port > 65535) throw new Error('Invalid listen port');
process.umask(0o077);
const dbFile = join(dirname(configPath), 'oauth.sqlite');
const state = lstatSync(dbFile, { throwIfNoEntry: false });
if (state && (!state.isFile() || (state.mode & 0o077))) throw new Error('Use a private SQLite state file (0600)');
const db = new DatabaseSync(dbFile);
const server = buildGateway(config, { db });
server.listen(config.port, '127.0.0.1', () => console.log('MCP gateway listening on loopback port ' + config.port));
for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => server.close(() => db.close()));
