import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, realpathSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const project = realpathSync(fileURLToPath(new URL('../', import.meta.url)));

export function outsideProject(path) {
  const absolute = realpathSync(path);
  const rel = relative(project, absolute);
  if (!isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + sep)) {
    throw new Error('Keep private config, bootstrap credentials and state outside the project');
  }
  return absolute;
}

// Read once at startup. Never include the path, file contents or OS error in logs.
export function readUpstreamBearer(path, id) {
  if (path === undefined) return undefined;
  const message = 'Invalid upstreamBearerTokenFile for ' + id;
  const invalid = new Error(message +
    ': use an absolute path to a private token file (0600) in a private directory (0700) outside the project');
  if (typeof path !== 'string' || !isAbsolute(path) || path.endsWith(sep)) throw invalid;
  const privateOwner = stat => stat.uid === process.getuid() && !(stat.mode & 0o077);
  let fd, token;
  try {
    const dir = outsideProject(dirname(path));
    const parent = lstatSync(dir);
    if (!parent.isDirectory() || !privateOwner(parent)) throw invalid;
    // Check and read the same file. A symlink or FIFO must not redirect or block startup.
    fd = openSync(join(dir, basename(path)), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const file = fstatSync(fd);
    if (!file.isFile() || !privateOwner(file) || file.size < 1 || file.size > 8192) throw invalid;
    token = readFileSync(fd, 'utf8').replace(/\r?\n$/, '');
  } catch {
    throw invalid;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
  if (!/^[A-Za-z0-9._~+/-]+=*$/.test(token)) {
    throw new Error(message + ': expected a single token without the Bearer prefix');
  }
  return token;
}
