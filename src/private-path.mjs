import { realpathSync } from 'node:fs';
import { isAbsolute, relative, sep } from 'node:path';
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
