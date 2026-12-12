import { localConfig, saveConfig } from './setup.mjs';

saveConfig(localConfig(), process.argv[2]);
