import { type ChildProcessWithoutNullStreams, spawn } from 'child_process';
import { auditLogger } from '../utils/audit.js';

export interface ExecutionResult {
  success: boolean;
  stdout: string;
  stderr: string;
  exitCode: number | null;
  timedOut: boolean;
}

/** How a command is recorded in the audit log. */
export interface AuditInfo {
  auditName: string;
  auditArgs: string[];
  /** When the caller started handling the command, for the logged duration. */
  startTime: number;
}

/**
 * The result for a command that could not be started. With `audit`, the
 * attempt is logged like a command that ran, with no exit code.
 */
export function notStarted(stderr: string, audit?: AuditInfo): ExecutionResult {
  if (audit) {
    auditLogger.logCommandExecution(audit.auditName, audit.auditArgs, null, Date.now() - audit.startTime);
  }
  return { success: false, stdout: '', stderr, exitCode: null, timedOut: false };
}

// After the timeout's SIGTERM, how long to wait before SIGKILL and giving up.
const DEFAULT_KILL_GRACE_MS = 5000;

export interface ProcessOptions extends AuditInfo {
  /** The directory to start in (see `withWorkDirectory`). */
  cwd: string;
  env?: Record<string, string>;
  /** Kill the program after this many milliseconds. */
  timeout: number;
  /** How long a killed program gets to exit (default 5 s). */
  killGraceMs?: number;
}

/**
 * Start `file` (an absolute path) with `args`, without a shell, and collect
 * its output. Each argument reaches the program as one literal argv entry.
 * A program that cannot start resolves to a failed result (see `notStarted`);
 * one that started resolves when it exits, and never rejects.
 *
 * At the timeout the program gets SIGTERM, then SIGKILL after the grace
 * period. If its output pipes are still open then (a child it started holds
 * them), the result is returned anyway rather than waiting forever.
 */
export function runProcess(file: string, args: string[], options: ProcessOptions): Promise<ExecutionResult> {
  return new Promise((resolve) => {
    let proc: ChildProcessWithoutNullStreams;
    try {
      proc = spawn(file, args, {
        cwd: options.cwd,
        env: { ...process.env, ...options.env },
        shell: false,
        windowsHide: true
      });
    } catch (error: unknown) {
      // Invalid arguments, such as a NUL byte, throw instead of emitting 'error'.
      resolve(notStarted(error instanceof Error ? error.message : String(error), options));
      return;
    }

    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let settled = false;
    let graceId: NodeJS.Timeout | undefined;

    const settle = (result: ExecutionResult): void => {
      clearTimeout(timeoutId);
      clearTimeout(graceId);
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const finish = (code: number | null): void => {
      if (settled) return;
      auditLogger.logCommandExecution(options.auditName, options.auditArgs, code, Date.now() - options.startTime);
      settle({
        success: code === 0 && !timedOut,
        stdout: stdout.trim(),
        stderr: stderr.trim(),
        exitCode: code,
        timedOut
      });
    };

    const timeoutId = setTimeout(() => {
      timedOut = true;
      proc.kill('SIGTERM');
      graceId = setTimeout(() => {
        proc.kill('SIGKILL');
        finish(null);
      }, options.killGraceMs ?? DEFAULT_KILL_GRACE_MS);
    }, options.timeout);

    proc.stdout.on('data', (data) => {
      stdout += data.toString();
    });

    proc.stderr.on('data', (data) => {
      stderr += data.toString();
    });

    proc.on('close', finish);

    proc.on('error', (err) => {
      if (proc.pid !== undefined) {
        // The program is running (for example, killing it failed): keep the
        // error; 'close' or the grace period ends the run.
        stderr += `\n${err.message}`;
        return;
      }
      // It never started. Node may still emit 'close', which is then ignored.
      if (settled) return;
      settle(notStarted(err.message, options));
    });
  });
}
