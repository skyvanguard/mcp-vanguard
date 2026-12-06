import { getConfig } from '../config.js';
import { auditLogger } from '../utils/audit.js';
import { isAllowedCommand } from './allowlist.js';
import { resolveWindowsCommand } from './command-path.js';
import { type ExecutionResult, notStarted, runProcess } from './process.js';
import { NO_WORK_DIRECTORY, withWorkDirectory } from './work-dir.js';

export type { ExecutionResult } from './process.js';

// Fixed at build time, with no shells or interpreters (cmd, powershell):
// they would run whatever their arguments say, which defeats the allowlist.
const COMMAND_ALLOWLIST: ReadonlySet<string> = new Set([
  'nmap', 'ffuf', 'nuclei', 'ping', 'tracert',
  'nslookup', 'ipconfig', 'netstat', 'curl'
]);

export function getAllowlist(): string[] {
  return [...COMMAND_ALLOWLIST];
}

/**
 * Run an allowlisted Windows program.
 *
 * The program is started directly, without a shell: each argument reaches it
 * as one literal argv entry, so `&`, `|`, `%VAR%` and the like in a target
 * are never interpreted. It is started by its absolute path from PATH, never
 * from the working directory (see `resolveWindowsCommand`), and runs in a new
 * empty directory (see `withWorkDirectory`).
 */
export async function executeWindows(
  command: string,
  args: string[] = [],
  options: {
    timeout?: number;
    env?: Record<string, string>;
  } = {}
): Promise<ExecutionResult> {
  const config = getConfig();
  const timeout = options.timeout ?? config.timeout;
  const startTime = Date.now();

  if (!isAllowedCommand(command, COMMAND_ALLOWLIST)) {
    auditLogger.logSecurityEvent('executor', 'blocked_command', { command });
    return {
      success: false,
      stdout: '',
      stderr: `Command not allowed: ${command}`,
      exitCode: -1,
      timedOut: false
    };
  }

  const audit = { auditName: command, auditArgs: args, startTime };
  const executable = await resolveWindowsCommand(command);
  if (!executable) {
    return notStarted(`Command not found on PATH: ${command}`, audit);
  }

  const run = await withWorkDirectory(cwd => runProcess(executable, args, {
    ...audit,
    cwd,
    env: options.env,
    timeout
  }));
  return run.ok ? run.value : notStarted(NO_WORK_DIRECTORY, audit);
}

/**
 * Whether `executeWindows` can start `command`: it is allowlisted and an
 * .exe or .com of that name is in a PATH directory. A .bat or .cmd shim does
 * not count, so tools fall back to WSL instead of failing to start it.
 */
export async function checkCommandExists(command: string): Promise<boolean> {
  return isAllowedCommand(command, COMMAND_ALLOWLIST)
    && (await resolveWindowsCommand(command)) !== undefined;
}

export async function executeWithRetry(
  command: string,
  args: string[] = [],
  options: {
    timeout?: number;
    env?: Record<string, string>;
    maxRetries?: number;
    retryDelayMs?: number;
  } = {}
): Promise<ExecutionResult> {
  const maxRetries = options.maxRetries ?? 3;
  const retryDelayMs = options.retryDelayMs ?? 1000;

  let lastResult: ExecutionResult | null = null;

  for (let attempt = 0; attempt < maxRetries; attempt++) {
    lastResult = await executeWindows(command, args, options);

    if (lastResult.success) {
      return lastResult;
    }

    if (attempt < maxRetries - 1) {
      await new Promise(resolve => setTimeout(resolve, retryDelayMs));
    }
  }

  return lastResult!;
}
