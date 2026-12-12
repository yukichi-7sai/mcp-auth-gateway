import { isDeepStrictEqual } from 'node:util';
import { SkillsClient } from '@modelcontextprotocol/client/ext/skills';
import {
  GetSkillRequestParamsSchema, ListSkillsRequestParamsSchema,
  SKILL_LIMITS, SKILLS_EXTENSION_ID, SKILLS_GET_METHOD, SKILLS_LIST_METHOD
} from '@modelcontextprotocol/core/ext/skills';
import { ProtocolErrorCode } from '@modelcontextprotocol/server';
import { privateCache, ReadError, readUpstream } from './upstream.mjs';

export const skillCapabilities = () => ({ resources: {}, extensions: { [SKILLS_EXTENSION_ID]: {} } });
export const supportsSkills = client => !!client.getServerCapabilities()?.resources && new SkillsClient(client).supported;

// A URI is an opaque key into this service's verified listing, never a URL
// to fetch. No catalog is shared between services, callers or requests.
function withSkills(r, operation) {
  return readUpstream(r, async (client, options) => {
    if (!supportsSkills(client)) throw new ReadError(ProtocolErrorCode.MethodNotFound, 'Skills not supported');
    const api = new SkillsClient(client);
    const { skills } = await api.list({}, options); // Walk and validate every upstream page.
    const listed = skills.filter(({ resources }) => Array.isArray(resources) &&
      resources.length <= SKILL_LIMITS.files &&
      resources.reduce((size, file) => size + file.size, 0) <= SKILL_LIMITS.bytes);
    return operation(listed, api, options);
  });
}

export function registerSkills(mcp, r) {
  mcp.setRequestHandler(SKILLS_LIST_METHOD, { params: ListSkillsRequestParamsSchema }, params => {
    if (params.cursor !== undefined) throw new ReadError(ProtocolErrorCode.InvalidParams, 'Unexpected cursor');
    return withSkills(r, skills => ({ skills, ...privateCache }));
  });
  mcp.setRequestHandler(SKILLS_GET_METHOD, { params: GetSkillRequestParamsSchema }, ({ uri }) =>
    withSkills(r, async (listed, api, options) => {
      const advertised = listed.find(skill => skill.uri === uri);
      if (!advertised) throw new ReadError(ProtocolErrorCode.InvalidParams, 'No such skill');
      const { skill } = await api.get(uri, options);
      if (!isDeepStrictEqual(skill, advertised)) throw new Error('Skill changed during lookup');
      return { skill, ...privateCache };
    }));

  // Declare resources only for reading skill files, never enumerate the
  // upstream server's other resources, templates or subscriptions.
  mcp.setRequestHandler('resources/list', async () => ({ resources: [], ...privateCache }));
  mcp.setRequestHandler('resources/templates/list', async () => ({ resourceTemplates: [], ...privateCache }));
  mcp.setRequestHandler('resources/read', ({ params: { uri } }) =>
    withSkills(r, async (listed, api, options) => {
      const owners = listed.filter(skill => skill.resources.some(file => file.uri === uri));
      if (owners.length !== 1) throw new ReadError(ProtocolErrorCode.InvalidParams, 'Skill file not found', { uri });
      // SkillsClient checks byte count, SHA-256, and SKILL.md frontmatter.
      const file = await api.read(owners[0], uri, { ...options, cacheMode: 'refresh' });
      if (!file.verified || file.uri !== uri) throw new Error('Unverified skill file');
      const data = file.text === undefined ? { blob: Buffer.from(file.bytes).toString('base64') } : { text: file.text };
      return { contents: [{ uri, mimeType: file.mimeType, ...data }], ...privateCache };
    }));
}
