import { readFileSync } from 'node:fs';
import { productionConfig, saveConfig } from './setup.mjs';

const [, , origin, template, directory] = process.argv;
if (!origin || !template || process.argv.length > 5) {
  throw new Error('Usage: npm run setup:production -- <https-origin> <template.json> [directory]');
}
saveConfig(productionConfig(origin, JSON.parse(readFileSync(template, 'utf8'))), directory);
