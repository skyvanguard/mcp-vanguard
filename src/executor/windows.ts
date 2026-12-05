import { spawn } from 'child_process';
import { getConfig } from '../config.js';
import { auditLogger } from '../utils/audit.js';
import { isAllowedCommand } from './allowlist.js';

export interface ExecutionResult {
  success: boolean;
  stdout: string;
  stderr: string;
  exitCode: number | null;
  timedOut: boolean;
}

// Fixed at build time, with no shells or interpreters (cmd, powershell):
// they would run whatever their arguments say, which defeats the allowlist.
const COMMAND_ALLOWLIST: ReadonlySet<string> = new Set([
  'nmap', 'ffuf', 'nuclei', 'where', 'ping', 'tracert',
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
 * are never interpreted.
 */
export async function executeWindows(
  command: string,
  args: string[] = [],
  options: {
    timeout?: number;
    cwd?: string;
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

  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let timedOut = false;

    const proc = spawn(command, args, {
      cwd: options.cwd,
      env: { ...process.env, ...options.env },
      shell: false,
      windowsHide: true
    });

    const timeoutId = setTimeout(() => {
      timedOut = true;
      proc.kill('SIGTERM');
    }, timeout);

    proc.stdout.on('data', (data) => {
      stdout += data.toString();
    });

    proc.stderr.on('data', (data) => {
      stderr += data.toString();
    });

    proc.on('close', (code) => {
      clearTimeout(timeoutId);
      const duration = Date.now() - startTime;
      auditLogger.logCommandExecution(command, args, code, duration);
      resolve({
        success: code === 0 && !timedOut,
        stdout: stdout.trim(),
        stderr: stderr.trim(),
        exitCode: code,
        timedOut
      });
    });

    proc.on('error', (err) => {
      clearTimeout(timeoutId);
      resolve({
        success: false,
        stdout: '',
        stderr: err.message,
        exitCode: null,
        timedOut: false
      });
    });
  });
}

export async function checkCommandExists(command: string): Promise<boolean> {
  const result = await executeWindows('where', [command]);
  return result.success;
}

export async function executeWithRetry(
  command: string,
  args: string[] = [],
  options: {
    timeout?: number;
    cwd?: string;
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
