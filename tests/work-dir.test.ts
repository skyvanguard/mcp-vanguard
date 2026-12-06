import { describe, it, expect, afterEach, vi } from 'vitest';
import { existsSync, readdirSync } from 'node:fs';

// Lets a test point the temp directory somewhere unusable.
const tempOverride = vi.hoisted(() => ({ value: undefined as string | undefined }));
vi.mock('node:os', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:os')>();
  return { ...actual, tmpdir: () => tempOverride.value ?? actual.tmpdir() };
});

import { tmpdir } from 'node:os';
import { withWorkDirectory } from '../src/executor/work-dir.js';
import { auditLogger } from '../src/utils/audit.js';

afterEach(() => {
  tempOverride.value = undefined;
  vi.restoreAllMocks();
});

describe('withWorkDirectory', () => {
  it('gives each run a new empty directory under the temp directory, and removes it afterwards', async () => {
    const seen: string[] = [];
    const task = async (dir: string) => {
      expect(dir.startsWith(tmpdir())).toBe(true);
      expect(readdirSync(dir)).toEqual([]);
      seen.push(dir);
      return dir.length;
    };

    const first = await withWorkDirectory(task);
    const second = await withWorkDirectory(task);

    expect(first).toEqual({ ok: true, value: seen[0].length });
    expect(second.ok).toBe(true);
    expect(seen[0]).not.toBe(seen[1]);
    expect(seen.some(existsSync)).toBe(false);
  });

  it('removes the directory even when the task throws, including what the task wrote', async () => {
    let dir = '';

    await expect(withWorkDirectory(async (d) => {
      dir = d;
      const { writeFile } = await import('node:fs/promises');
      await writeFile(`${d}/-`, 'ffuf output');
      throw new Error('boom');
    })).rejects.toThrow('boom');

    expect(dir).not.toBe('');
    expect(existsSync(dir)).toBe(false);
  });

  it.each([
    ['a relative path', 'relative-temp'],
    ['a UNC share', '\\\\server\\share\\temp']
  ])('does not run the task when the temp directory is %s, and logs why', async (_label, temp) => {
    tempOverride.value = temp;
    const logSpy = vi.spyOn(auditLogger, 'log');
    const task = vi.fn(async () => 'ran');

    expect(await withWorkDirectory(task)).toEqual({ ok: false });
    expect(task).not.toHaveBeenCalled();
    expect(logSpy).toHaveBeenCalledWith(expect.objectContaining({
      action: 'work_dir_failed',
      error: `unusable temp directory: ${temp}`
    }));
  });

  it.runIf(process.platform === 'win32')('accepts a temp directory written with forward slashes', async () => {
    tempOverride.value = tmpdir().replaceAll('\\', '/');

    const run = await withWorkDirectory(async (dir) => existsSync(dir));

    expect(run).toEqual({ ok: true, value: true });
  });
});
