import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { auditLogger, AuditLevel } from '../utils/audit.js';

export const NO_WORK_DIRECTORY = 'Could not create a working directory for the command';

// The temp directory must be absolute, and on Windows a drive-letter path:
// a UNC TEMP may be a share other machines write to, and WSL cannot map it
// (executeWSL then refuses to start the program).
const DRIVE_LETTER_PATH = /^[A-Za-z]:[\\/]/;

// WSL keeps the directory open for a few tens of milliseconds after the
// program exits, so removal is retried (EPERM / EBUSY, linear backoff).
const REMOVE_RETRIES = 10;
const REMOVE_RETRY_DELAY_MS = 50;

export type WorkDirectoryRun<T> = { ok: true; value: T } | { ok: false };

/**
 * Run `task` with a new empty directory private to this run, then remove it.
 * `{ ok: false }` means the directory could not be created and `task` did not run.
 *
 * Programs read more than their arguments from their working directory:
 * nuclei resolves a relative `-t` path there before its templates directory,
 * and Windows searches it for DLLs. The server's own working directory may be
 * an untrusted workspace such as a cloned repository, and a directory shared
 * between runs could hold what an earlier program wrote, so every program
 * starts in a fresh one.
 */
export async function withWorkDirectory<T>(task: (dir: string) => Promise<T>): Promise<WorkDirectoryRun<T>> {
  const dir = await createWorkDirectory();
  if (!dir) return { ok: false };

  try {
    return { ok: true, value: await task(dir) };
  } finally {
    await removeWorkDirectory(dir);
  }
}

async function createWorkDirectory(): Promise<string | undefined> {
  try {
    const parent = tmpdir();
    const isUsable = process.platform === 'win32' ? DRIVE_LETTER_PATH.test(parent) : isAbsolute(parent);
    if (!isUsable) {
      throw new Error(`unusable temp directory: ${parent}`);
    }
    return await mkdtemp(join(parent, 'mcp-vanguard-run-'));
  } catch (error: unknown) {
    logProblem('work_dir_failed', error);
    return undefined;
  }
}

async function removeWorkDirectory(dir: string): Promise<void> {
  try {
    await rm(dir, { recursive: true, force: true, maxRetries: REMOVE_RETRIES, retryDelay: REMOVE_RETRY_DELAY_MS });
  } catch (error: unknown) {
    // The command already ran; an empty directory left in the user's temp folder is harmless.
    logProblem('work_dir_cleanup_failed', error);
  }
}

function logProblem(action: string, error: unknown): void {
  auditLogger.log({
    level: AuditLevel.WARN,
    tool: 'executor',
    action,
    result: 'failure',
    error: error instanceof Error ? error.message : String(error)
  });
}
