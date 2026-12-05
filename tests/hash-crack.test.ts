import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import type { ExecutionResult } from '../src/executor/windows.js';

type ExecuteWSL = (command: string, args?: string[], options?: object) => Promise<ExecutionResult>;

type Rm = typeof import('node:fs/promises').rm;

const state = vi.hoisted(() => ({ tempRoot: '' }));
const executeWSLMock = vi.hoisted(() => vi.fn<ExecuteWSL>());
const rmMock = vi.hoisted(() => vi.fn<Rm>());

// rm runs for real unless a test makes it fail once.
vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs/promises')>();
  rmMock.mockImplementation(actual.rm);
  return { ...actual, rm: rmMock };
});

// Each test gets its own temp root, so leftovers are checked exactly.
vi.mock('node:os', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:os')>();
  return { ...actual, tmpdir: () => state.tempRoot || actual.tmpdir() };
});

// The real allowlist blocks john; stand in for WSL to drive the whole flow.
vi.mock('../src/executor/wsl.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/executor/wsl.js')>()),
  executeWSL: executeWSLMock,
  checkWSLCommandExists: vi.fn(async () => true)
}));

import { hashCrack, hashCrackSchema } from '../src/tools/crypto/hash-crack.js';
import { auditLogger } from '../src/utils/audit.js';

const HOSTILE_HASH = "x'; id; '";

const ok = (stdout = ''): ExecutionResult => ({ success: true, stdout, stderr: '', exitCode: 0, timedOut: false });

describe('hash_crack', () => {
  beforeEach(async () => {
    const { tmpdir } = await vi.importActual<typeof import('node:os')>('node:os');
    state.tempRoot = await mkdtemp(join(tmpdir(), 'vanguard-hash-test-'));
    executeWSLMock.mockReset();
  });

  afterEach(async () => {
    await rm(state.tempRoot, { recursive: true, force: true });
    state.tempRoot = '';
  });

  it('writes the hash to a file and never puts it on a command line', async () => {
    let written = '';
    executeWSLMock.mockImplementation(async (_command, args = []) => {
      if (args.includes('--show')) return ok('?:secret\n\n1 password hash cracked, 0 left');
      const [workDir] = await readdir(state.tempRoot);
      written = await readFile(join(state.tempRoot, workDir, 'hash.txt'), 'utf8');
      return ok();
    });

    const result = await hashCrack(hashCrackSchema.parse({ hash: HOSTILE_HASH }));

    expect(result).toMatchObject({ success: true, cracked: true, password: 'secret' });
    expect(written).toBe(`${HOSTILE_HASH}\n`);
    for (const [command, args = []] of executeWSLMock.mock.calls) {
      expect(command).toBe('john');
      expect(args.some(arg => arg.includes(HOSTILE_HASH))).toBe(false);
      expect(args.at(-1)).toMatch(/\/hash\.txt$/);
      if (process.platform === 'win32') {
        expect(args.at(-1)).toMatch(/^\/mnt\/[a-z]\//);
      }
    }
    expect(await readdir(state.tempRoot)).toEqual([]);
  });

  it('removes the temp folder when john throws', async () => {
    executeWSLMock.mockRejectedValue(new Error('spawn wsl ENOENT'));

    const result = await hashCrack(hashCrackSchema.parse({ hash: 'abc' }));

    expect(result).toMatchObject({ success: false, cracked: false, error: 'spawn wsl ENOENT' });
    expect(await readdir(state.tempRoot)).toEqual([]);
  });

  it('reports a john failure instead of "Password not found"', async () => {
    executeWSLMock.mockResolvedValue({
      success: false,
      stdout: '',
      stderr: 'Command not allowed in WSL: john',
      exitCode: -1,
      timedOut: false
    });

    const result = await hashCrack(hashCrackSchema.parse({ hash: 'abc' }));

    expect(result).toMatchObject({ success: false, error: 'Command not allowed in WSL: john' });
    expect(executeWSLMock).toHaveBeenCalledTimes(1);
  });

  it('reports a timeout as such', async () => {
    executeWSLMock.mockResolvedValue({ success: false, stdout: '', stderr: 'Loaded 1 password hash', exitCode: null, timedOut: true });

    const result = await hashCrack(hashCrackSchema.parse({ hash: 'abc', timeout: 5000 }));

    expect(result).toMatchObject({ success: false, error: 'John the Ripper timed out after 5000 ms' });
  });

  it('keeps its result and logs it when the temp folder cannot be removed', async () => {
    executeWSLMock.mockResolvedValue(ok());
    rmMock.mockRejectedValueOnce(new Error('EBUSY: resource busy or locked'));
    auditLogger.clear();

    const result = await hashCrack(hashCrackSchema.parse({ hash: 'abc' }));

    expect(result).toMatchObject({ success: true, cracked: false, error: 'Password not found in wordlist' });
    const cleanupFailures = auditLogger.getRecentActivity(10).filter(entry => entry.action === 'temp_cleanup_failed');
    expect(cleanupFailures).toHaveLength(1);
  });

  it('refuses a hash that spans several lines before touching the disk', async () => {
    const result = await hashCrack(hashCrackSchema.parse({ hash: 'abc\nroot:x:0:0' }));

    expect(result).toMatchObject({ success: false, error: 'Hash must be a single line' });
    expect(executeWSLMock).not.toHaveBeenCalled();
    expect(await readdir(state.tempRoot)).toEqual([]);
  });
});
