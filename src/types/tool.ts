import { z } from 'zod';
import { PermissionTier } from '../config.js';

export type ExecutionMode = 'native' | 'api' | 'wsl' | 'hybrid';

/**
 * Whether a call needs a defined scope: always, never, or depending on the
 * call's validated arguments, for a tool that only names a target in some
 * modes.
 */
export type ScopeRequirement = boolean | ((args: Record<string, unknown>) => boolean);

export interface ToolDefinition {
  name: string;
  description: string;
  category: string;
  permission: PermissionTier;
  schema: z.ZodObject<z.ZodRawShape>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  handler: (args: any) => any;
  executionMode: ExecutionMode;
  wslCommands?: string[];
  windowsCommands?: string[];
  requiresScope?: ScopeRequirement;
  tags?: string[];
}
