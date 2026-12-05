import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type CallToolResult
} from '@modelcontextprotocol/sdk/types.js';

import { PermissionTier, getScope } from './config.js';
import { registry } from './registry.js';
import type { ToolDefinition } from './types/tool.js';
import { auditLogger } from './utils/audit.js';
import {
  toSafeError,
  formatSafeError,
  validationErrorToSafeError,
  ToolError,
  type SafeError
} from './utils/safe-error.js';

import { reconTools } from './tools/recon/index.js';
import { webTools } from './tools/web/index.js';
import { osintTools } from './tools/osint/index.js';
import { utilsTools } from './tools/utils/index.js';
import { networkTools } from './tools/network/index.js';
import { exploitTools } from './tools/exploit/index.js';
import { cryptoTools } from './tools/crypto/index.js';
import { cloudTools } from './tools/cloud/index.js';
import { containerTools } from './tools/container/index.js';
import { analysisTools } from './tools/analysis/index.js';

// Register all tools
registry.registerAll([
  ...reconTools,
  ...webTools,
  ...osintTools,
  ...utilsTools,
  ...networkTools,
  ...exploitTools,
  ...cryptoTools,
  ...cloudTools,
  ...containerTools,
  ...analysisTools
]);

export async function createServer(): Promise<Server> {
  const server = new Server(
    {
      name: 'mcp-vanguard',
      version: '2.8.0'
    },
    {
      capabilities: {
        tools: {}
      }
    }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    return { tools: registry.toMCPTools() };
  });

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: args } = request.params;
    const startTime = Date.now();

    const permission = registry.getPermission(name);
    if (permission === PermissionTier.BLOCKED) {
      auditLogger.logSecurityEvent(name, 'tool_blocked', { permission: 'BLOCKED' });
      return {
        content: [{
          type: 'text',
          text: formatSafeError(new ToolError('TOOL_BLOCKED', name).toSafeError())
        }],
        isError: true
      };
    }

    const tool = registry.get(name);
    if (!tool) {
      auditLogger.logToolCall(name, undefined, 'failure', undefined, 'Unknown tool');
      return {
        content: [{
          type: 'text',
          text: formatSafeError(new ToolError('INVALID_INPUT', name, 'Unknown tool').toSafeError())
        }],
        isError: true
      };
    }

    try {
      // Only the input check reports INVALID_INPUT: a schema error thrown
      // later by the handler is internal, and toSafeError reports it as such.
      const parsed = tool.schema.safeParse(args);
      if (!parsed.success) {
        return failedToolCall(name, validationErrorToSafeError(parsed.error, tool.schema, name), startTime);
      }

      if (needsScopeFirst(tool, parsed.data)) {
        auditLogger.logSecurityEvent(name, 'scope_required', { permission: tool.permission });
        return failedToolCall(name, new ToolError('SCOPE_VIOLATION', name, SCOPE_REQUIRED_DETAILS).toSafeError(), startTime);
      }

      const result = await tool.handler(parsed.data);

      const duration = Date.now() - startTime;
      auditLogger.logToolCall(name, undefined, 'success', undefined, undefined, duration);

      return {
        content: [{
          type: 'text',
          text: JSON.stringify(result, null, 2)
        }]
      };
    } catch (error) {
      return failedToolCall(name, toSafeError(error, name), startTime);
    }
  });

  return server;
}

const SCOPE_REQUIRED_DETAILS =
  'no scope is defined. Active tools need one: call vanguard_set_scope with the authorized targets first';

/**
 * An active tool that names a target may not run while the scope is empty:
 * an empty scope would otherwise let it reach any host. DANGEROUS tools with
 * no target (payload generators, local cracking), target-free modes of a
 * tool, and passive tools are not affected.
 */
function needsScopeFirst(tool: ToolDefinition, args: Record<string, unknown>): boolean {
  if (tool.permission !== PermissionTier.DANGEROUS || getScope().length > 0) {
    return false;
  }
  const requirement = tool.requiresScope;
  return typeof requirement === 'function' ? requirement(args) : requirement === true;
}

function failedToolCall(name: string, safeError: SafeError, startTime: number): CallToolResult {
  auditLogger.logToolCall(
    name,
    undefined,
    'failure',
    undefined,
    safeError.message,
    Date.now() - startTime
  );

  return {
    content: [{
      type: 'text',
      text: formatSafeError(safeError)
    }],
    isError: true
  };
}

export async function runServer(): Promise<void> {
  const server = await createServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
