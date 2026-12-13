import { Client, SERVER_INFO_META_KEY, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { AjvJsonSchemaValidator } from '@modelcontextprotocol/client/validators/ajv';
import { ProtocolError, ProtocolErrorCode } from '@modelcontextprotocol/server';

export const privateCache = { cacheScope: 'private', ttlMs: 0 };

// Build the upstream request from the service configuration alone. No caller
// credentials, cookies, MCP metadata, or resource URIs select a destination.
export async function withUpstream(endpoint, bearer, operation) {
  const client = new Client({ name: 'mcp-auth-gateway', version: '0.1.0' }, {
    versionNegotiation: { mode: 'auto' },
    inputRequired: { autoFulfill: false }
  });
  const signal = AbortSignal.timeout(5000);
  let cleanupSignal;
  const transport = new StreamableHTTPClientTransport(new URL(endpoint), {
    requestInit: { redirect: 'error' },
    fetch: (url, options) => {
      if (new URL(url).href !== endpoint) throw new Error('Unexpected upstream destination');
      const headers = new Headers(options?.headers);
      if (bearer) headers.set('Authorization', 'Bearer ' + bearer);
      else headers.delete('Authorization');
      const deadline = options?.method === 'DELETE' && cleanupSignal ? cleanupSignal : signal;
      return fetch(url, {
        ...options, headers, redirect: 'error',
        signal: options?.signal ? AbortSignal.any([deadline, options.signal]) : deadline
      });
    }
  });
  try {
    const options = { signal, timeout: 5000 };
    await client.connect(transport, options);
    return await operation(client, options);
  } finally {
    if (transport.sessionId) {
      // The call may already have exhausted its deadline. Allow a bounded
      // best-effort session shutdown without changing the tool result.
      cleanupSignal = AbortSignal.timeout(1000);
      await transport.terminateSession().catch(() => {});
    }
    await client.close().catch(() => {});
  }
}

// Only locally constructed errors may cross the trust boundary.
export class ReadError extends ProtocolError {}

export async function readUpstream(r, operation) {
  if (r.active >= (r.limits.maxConcurrent ?? Infinity)) {
    throw new ReadError(ProtocolErrorCode.InternalError, 'Busy; try again later');
  }
  r.active++;
  try {
    return await r.withUpstream(operation);
  } catch (error) {
    // ProtocolError instanceof checks are brand-based across SDK bundles.
    if (error?.constructor === ReadError) throw error;
    throw new ReadError(ProtocolErrorCode.InternalError, 'Upstream request failed');
  } finally {
    r.active--;
  }
}

export async function listTools(client, options) {
  const { tools } = await client.listTools({}, options); // SDK checks and joins all pages.
  if (new Set(tools.map(tool => tool.name)).size !== tools.length) throw new Error('Ambiguous tool catalog');
  return tools;
}

export async function mcpForward(r, name, args) {
  return r.withUpstream(async (client, options) => {
    const params = { name, arguments: args };
    let result;
    if (r.entry.toolMode === 'all') {
      const tool = (await listTools(client, options)).find(item => item.name === name);
      if (!tool || !new AjvJsonSchemaValidator().getValidator(tool.inputSchema)(args).valid) {
        return { isError: true };
      }
      // Pin the advertised definition: validate output and mirror declared
      // argument headers, without refreshing and replaying a failed call.
      result = await client.callTool(params, { ...options, toolDefinition: tool });
    } else {
      result = await client.request({ method: 'tools/call', params }, options);
    }
    if (result._meta) delete result._meta[SERVER_INFO_META_KEY];
    return result;
  });
}
