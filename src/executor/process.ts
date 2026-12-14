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

// After a SIGTERM, how long to wait before SIGKILL and giving up.
const DEFAULT_KILL_GRACE_MS = 5000;

// The most output kept from each of stdout and stderr. What a program prints
// often comes from the target it scans, so it cannot be allowed to fill memory.
const DEFAULT_MAX_OUTPUT_BYTES = 16 * 1024 * 1024;

type OutputStream = 'stdout' | 'stderr';

export interface ProcessOptions extends AuditInfo {
  /** The directory to start in (see `withWorkDirectory`). */
  cwd: string;
  env?: Record<string, string>;
  /** Kill the program after this many milliseconds. */
  timeout: number;
  /** How long a killed program gets to exit (default 5 s). */
  killGraceMs?: number;
  /** Kill the program, and discard its output, when stdout or stderr passes this many bytes (default 16 MiB each). */
  maxOutputBytes?: number;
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
 *
 * A program that writes more than `maxOutputBytes` to stdout or to stderr is
 * killed the same way and its output is discarded: the result is a failure
 * with no stdout, whose stderr gives the reason. Callers treat any stdout as
 * a usable result, so output cut at the limit must not reach them.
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

    const maxOutputBytes = Math.max(0, options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES);
    // Kept as bytes and decoded once at the end, so a character split across
    // two chunks is read whole.
    const chunks: Record<OutputStream, Buffer[]> = { stdout: [], stderr: [] };
    const outputBytes: Record<OutputStream, number> = { stdout: 0, stderr: 0 };
    const text = (stream: OutputStream): string => Buffer.concat(chunks[stream]).toString().trim();
    let timedOut = false;
    let overOutputLimit = false;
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
      const stderr = text('stderr');
      settle({
        success: code === 0 && !timedOut && !overOutputLimit,
        stdout: text('stdout'),
        stderr: overOutputLimit
          ? `Stopped: the program wrote more than ${maxOutputBytes} bytes of output.\n${stderr}`.trim()
          : stderr,
        exitCode: code,
        timedOut
      });
    };

    // SIGTERM now, SIGKILL after the grace period, and then stop waiting.
    const kill = (): void => {
      if (graceId !== undefined) return;
      proc.kill('SIGTERM');
      graceId = setTimeout(() => {
        proc.kill('SIGKILL');
        finish(null);
      }, options.killGraceMs ?? DEFAULT_KILL_GRACE_MS);
    };

    const timeoutId = setTimeout(() => {
      timedOut = true;
      kill();
    }, options.timeout);

    // Keeps the part of the chunk that fits under the limit. The first chunk
    // that does not fit kills the program and discards what was collected.
    // The streams have no encoding set, so each chunk is a Buffer.
    const collect = (stream: OutputStream) => (data: Buffer): void => {
      if (overOutputLimit) return;
      const kept = data.subarray(0, maxOutputBytes - outputBytes[stream]);
      if (kept.length > 0) {
        chunks[stream].push(kept);
        outputBytes[stream] += kept.length;
      }
      // A program already killed by the timeout stays a timeout: what it
      // writes past the limit while it exits is only dropped.
      if (kept.length === data.length || timedOut) return;
      overOutputLimit = true;
      chunks.stdout = [];
      chunks.stderr = [];
      // The run now ends within the grace period, so it is not also a timeout.
      clearTimeout(timeoutId);
      kill();
    };

    proc.stdout.on('data', collect('stdout'));
    proc.stderr.on('data', collect('stderr'));

    proc.on('close', finish);

    proc.on('error', (err) => {
      if (proc.pid !== undefined) {
        // The program is running (for example, killing it failed): keep the
        // error; 'close' or the grace period ends the run.
        chunks.stderr.push(Buffer.from(`\n${err.message}`));
        return;
      }
      // It never started. Node may still emit 'close', which is then ignored.
      if (settled) return;
      settle(notStarted(err.message, options));
    });
  });
}
