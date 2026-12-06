import { describe, it, expect, afterEach } from 'vitest';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { resolveWindowsCommand } from '../src/executor/command-path.js';

/** An `isFile` that knows only `files`, recording every path it is asked about. */
function fakeFiles(...files: string[]) {
  const asked: string[] = [];
  const known = new Set(files);
  return {
    asked,
    isFile: async (candidate: string): Promise<boolean> => {
      asked.push(candidate);
      return known.has(candidate);
    }
  };
}

const resolve = (command: string, pathEnv: string, isFile: (p: string) => Promise<boolean>) =>
  resolveWindowsCommand(command, { platform: 'win32', pathEnv, isFile });

describe('resolveWindowsCommand', () => {
  it('finds nothing outside Windows', async () => {
    const fs = fakeFiles('C:\\bin\\nmap.exe');

    expect(await resolveWindowsCommand('nmap', { platform: 'linux', pathEnv: 'C:\\bin', isFile: fs.isFile }))
      .toBeUndefined();
    expect(fs.asked).toEqual([]);
  });

  it('looks only in absolute PATH directories, never relative to the working directory', async () => {
    const fs = fakeFiles('C:\\real\\nmap.exe', '.\\nmap.exe', 'bin\\nmap.exe', 'C:tools\\nmap.exe');

    expect(await resolve('nmap', '.;bin;C:tools;;C:\\real', fs.isFile)).toBe('C:\\real\\nmap.exe');
    expect(fs.asked).toEqual(['C:\\real\\nmap.com', 'C:\\real\\nmap.exe']);
  });

  it('follows PATH order, and tries .com before .exe within a directory', async () => {
    expect(await resolve('nmap', 'C:\\a;C:\\b', fakeFiles('C:\\a\\nmap.exe', 'C:\\b\\nmap.com').isFile))
      .toBe('C:\\a\\nmap.exe');
    expect(await resolve('nmap', 'C:\\a', fakeFiles('C:\\a\\nmap.exe', 'C:\\a\\nmap.com').isFile))
      .toBe('C:\\a\\nmap.com');
  });

  it('ignores .bat and .cmd shims, which Node cannot start without a shell', async () => {
    expect(await resolve('nmap', 'C:\\a', fakeFiles('C:\\a\\nmap.bat', 'C:\\a\\nmap.cmd', 'C:\\a\\nmap').isFile))
      .toBeUndefined();
  });

  it('accepts quoted and UNC PATH entries', async () => {
    expect(await resolve('nmap', '"C:\\Program Files\\Nmap"', fakeFiles('C:\\Program Files\\Nmap\\nmap.exe').isFile))
      .toBe('C:\\Program Files\\Nmap\\nmap.exe');
    expect(await resolve('nmap', '\\\\server\\share\\bin', fakeFiles('\\\\server\\share\\bin\\nmap.exe').isFile))
      .toBe('\\\\server\\share\\bin\\nmap.exe');
  });

  it('refuses anything but a bare name, without touching the disk', async () => {
    const fs = fakeFiles('C:\\bin\\nmap.exe');

    for (const command of ['nmap.exe', '..\\nmap', 'C:\\bin\\nmap', 'nmap&calc', '']) {
      expect(await resolve(command, 'C:\\bin', fs.isFile)).toBeUndefined();
    }
    expect(fs.asked).toEqual([]);
  });
});

describe.runIf(process.platform === 'win32')('resolveWindowsCommand on the real file system', () => {
  let dir = '';

  afterEach(async () => {
    if (dir) await rm(dir, { recursive: true, force: true });
    dir = '';
  });

  it('returns the .exe file and skips directories and shims', async () => {
    dir = await mkdtemp(join(tmpdir(), 'mcp-vanguard-path-'));
    const shims = join(dir, 'shims');
    const bin = join(dir, 'bin');
    await mkdir(shims);
    await mkdir(bin);
    await mkdir(join(shims, 'vgtool.exe'));
    await writeFile(join(shims, 'vgtool.bat'), '@echo off\r\n');
    await writeFile(join(bin, 'vgtool.exe'), '');

    const found = await resolveWindowsCommand('vgtool', { pathEnv: `.;${shims};${bin}` });

    expect(found).toBe(join(bin, 'vgtool.exe'));
  });
});
