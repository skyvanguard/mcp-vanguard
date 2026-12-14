import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { existsSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fakeChild, type SpawnFn } from './helpers/fake-child.js';
import { fakeExecutablePath } from './helpers/fake-path.js';

// Capture every spawn: these tests check what reaches the OS, not the tools.
const spawnMock = vi.hoisted(() => vi.fn<SpawnFn>());
vi.mock('child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('child_process')>()),
  spawn: spawnMock
}));

// PATH lookup has its own tests (command-path.test.ts); here it is a stub.
const resolveMock = vi.hoisted(() => vi.fn<(command: string) => Promise<string | undefined>>());
vi.mock('../src/executor/command-path.js', () => ({ resolveWindowsCommand: resolveMock }));

import { executeWindows, checkCommandExists } from '../src/executor/windows.js';
import { executeWSL, checkWSLAvailable, convertWindowsPathToWSL } from '../src/executor/wsl.js';
import { isAllowedCommand } from '../src/executor/allowlist.js';
import { auditLogger } from '../src/utils/audit.js';
import { NO_WORK_DIRECTORY } from '../src/executor/work-dir.js';

// Strings that run a second command if any shell (cmd.exe or bash) reads them.
const HOSTILE_ARGS = [
  'example.com & calc',
  'x | whoami',
  '$(id)',
  '`id`',
  'a; id',
  '%COMSPEC%',
  'q"uo\'te',
  'two words'
];

beforeEach(() => {
  spawnMock.mockReset();
  spawnMock.mockImplementation(() => fakeChild());
  resolveMock.mockReset();
  resolveMock.mockImplementation(async (command) => fakeExecutablePath(command));
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe('executors start programs without a shell', () => {
  it('executeWindows passes each argument as its own literal argv entry, with shell: false', async () => {
    await executeWindows('nslookup', ['-type=AXFR', ...HOSTILE_ARGS]);

    expect(spawnMock).toHaveBeenCalledTimes(1);
    const [, args, options] = spawnMock.mock.calls[0];
    expect(args).toEqual(['-type=AXFR', ...HOSTILE_ARGS]);
    expect(options.shell).toBe(false);
  });

  it('executeWSL uses wsl --exec, never bash -c, and keeps arguments literal', async () => {
    await executeWSL('dig', ['AXFR', ...HOSTILE_ARGS], { distro: 'kali-linux' });

    expect(spawnMock).toHaveBeenCalledTimes(1);
    const [, args, options] = spawnMock.mock.calls[0];
    expect(args).toEqual([
      '-d', 'kali-linux', '--exec',
      'env', '-C', convertWindowsPathToWSL(String(options.cwd)), '--',
      'dig', 'AXFR', ...HOSTILE_ARGS
    ]);
    expect(args).not.toContain('bash');
    expect(options.shell).toBeFalsy();
  });

  it('executeWSL names its env variables in WSLENV, after the ones already shared', async () => {
    vi.stubEnv('WSLENV', 'EXISTING/p');

    await executeWSL('dig', ['example.com'], { env: { SECRET: 'a b%c' } });

    const [, args, options] = spawnMock.mock.calls[0];
    expect(options.env).toMatchObject({ SECRET: 'a b%c', WSLENV: 'EXISTING/p:SECRET/u' });
    expect(args.join(' ')).not.toContain('a b%c');
  });

  it('executeWSL replaces an inherited WSLENV entry for the same name, whatever its flags', async () => {
    vi.stubEnv('WSLENV', 'SECRET/p:OTHER:');

    await executeWSL('dig', ['example.com'], { env: { SECRET: 'x' } });

    expect(spawnMock.mock.calls[0][2].env).toMatchObject({ WSLENV: 'OTHER:SECRET/u' });
  });

  it('executeWSL leaves WSLENV alone when it has no env', async () => {
    vi.stubEnv('WSLENV', 'EXISTING/p');

    await executeWSL('dig', ['example.com']);

    expect(spawnMock.mock.calls[0][2].env).toMatchObject({ WSLENV: 'EXISTING/p' });
  });

  it('executeWSL refuses an env value with a NUL byte, without repeating the value', async () => {
    const result = await executeWSL('dig', ['example.com'], { env: { SECRET: 'sekret\0x' } });

    expect(result).toMatchObject({ success: false, exitCode: -1 });
    expect(result.stderr).toContain('SECRET');
    expect(result.stderr).not.toContain('sekret');
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('executeWSL refuses env names that WSLENV cannot carry, without spawning', async () => {
    for (const name of ['A:B', 'A/u', 'WSLENV', 'wslenv', '1A', 'A B', '']) {
      const result = await executeWSL('dig', ['example.com'], { env: { [name]: 'x' } });

      expect(result).toMatchObject({ success: false, exitCode: -1 });
      expect(result.stderr).toContain('Invalid environment variable name');
    }
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('refuses commands that are not allowlisted, without spawning', async () => {
    const win = await executeWindows('powershell', ['-Command', 'calc']);
    const wsl = await executeWSL('bash', ['-c', 'id']);

    expect(win.success).toBe(false);
    expect(win.stderr).toContain('Command not allowed');
    expect(wsl.success).toBe(false);
    expect(wsl.stderr).toContain('Command not allowed in WSL');
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('refuses a path or extension that only ends in an allowlisted name', async () => {
    const results = await Promise.all([
      executeWindows('C:\\tmp\\nmap.exe', []),
      executeWindows('nmap.bat', []),
      executeWSL('/tmp/nmap', [])
    ]);

    for (const result of results) {
      expect(result.success).toBe(false);
    }
    expect(spawnMock).not.toHaveBeenCalled();
  });
});

describe('executors start programs by their absolute path from PATH', () => {
  it('executeWindows spawns the resolved path, not the bare name', async () => {
    await executeWindows('nmap', ['-sV']);

    expect(resolveMock).toHaveBeenCalledWith('nmap');
    expect(spawnMock.mock.calls[0][0]).toBe(fakeExecutablePath('nmap'));
  });

  it('executeWSL spawns the resolved wsl.exe', async () => {
    await executeWSL('dig', ['example.com'], { distro: 'kali-linux' });

    expect(resolveMock).toHaveBeenCalledWith('wsl');
    expect(spawnMock.mock.calls[0][0]).toBe(fakeExecutablePath('wsl'));
  });

  it('starts every program in a new empty directory, never the server\'s working directory', async () => {
    const seen: Array<{ dir: string; entries: string[] }> = [];
    spawnMock.mockImplementation((_file, _args, options) => {
      const dir = String(options.cwd);
      seen.push({ dir, entries: readdirSync(dir) });
      return fakeChild();
    });

    await executeWindows('nmap', ['-sV']);
    await executeWSL('dig', ['example.com']);
    await checkWSLAvailable();

    expect(seen).toHaveLength(3);
    expect(new Set(seen.map(({ dir }) => dir)).size).toBe(3);
    for (const { dir, entries } of seen) {
      expect(dir).not.toBe(process.cwd());
      expect(dir.startsWith(tmpdir())).toBe(true);
      expect(entries).toEqual([]);
      expect(existsSync(dir)).toBe(false);
    }
  });

  it('spawns nothing when the program is not on PATH', async () => {
    resolveMock.mockResolvedValue(undefined);

    const win = await executeWindows('nmap', []);
    const wsl = await executeWSL('dig', ['example.com']);

    expect(win).toMatchObject({ success: false, stderr: 'Command not found on PATH: nmap' });
    expect(wsl).toMatchObject({ success: false, stderr: 'WSL not found: wsl.exe is not on PATH' });
    expect(await checkWSLAvailable()).toBe(false);
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('audit-logs a command that could not start', async () => {
    resolveMock.mockResolvedValue(undefined);
    const logSpy = vi.spyOn(auditLogger, 'logCommandExecution');

    await executeWindows('nmap', ['-sV']);
    await executeWSL('dig', ['example.com']);

    expect(logSpy).toHaveBeenCalledWith('nmap', ['-sV'], null, expect.any(Number));
    expect(logSpy).toHaveBeenCalledWith('wsl:dig', ['example.com'], null, expect.any(Number));
  });

  it('spawns nothing, and says why, when no work directory can be created', async () => {
    for (const name of ['TEMP', 'TMP', 'TMPDIR']) vi.stubEnv(name, 'relative-temp');
    const logSpy = vi.spyOn(auditLogger, 'logCommandExecution');

    const win = await executeWindows('nmap', ['-sV']);
    const wsl = await executeWSL('dig', ['example.com']);

    for (const result of [win, wsl]) {
      expect(result).toMatchObject({ success: false, stderr: NO_WORK_DIRECTORY, exitCode: null });
    }
    expect(spawnMock).not.toHaveBeenCalled();
    expect(logSpy).toHaveBeenCalledWith('nmap', ['-sV'], null, expect.any(Number));
  });
});

describe('checkCommandExists', () => {
  it('answers from PATH lookup without starting any program', async () => {
    expect(await checkCommandExists('nmap')).toBe(true);

    resolveMock.mockResolvedValue(undefined);
    expect(await checkCommandExists('nmap')).toBe(false);

    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('is false for commands executeWindows would refuse', async () => {
    expect(await checkCommandExists('powershell')).toBe(false);
    expect(await checkCommandExists('where')).toBe(false);
    expect(resolveMock).not.toHaveBeenCalled();
  });
});

describe('isAllowedCommand', () => {
  const allowlist = new Set(['nmap', 'ssh-audit']);

  it('accepts bare allowlisted names only', () => {
    expect(isAllowedCommand('nmap', allowlist)).toBe(true);
    expect(isAllowedCommand('ssh-audit', allowlist)).toBe(true);
    expect(isAllowedCommand('NMAP', allowlist)).toBe(false);
    expect(isAllowedCommand('nmap ', allowlist)).toBe(false);
    expect(isAllowedCommand('nmap&calc', allowlist)).toBe(false);
    expect(isAllowedCommand('curl', allowlist)).toBe(false);
  });
});
