import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { fakeChild, type SpawnFn } from './helpers/fake-child.js';

// Every subprocess goes through this mock: input that fails validation must
// never reach it.
const spawnMock = vi.hoisted(() => vi.fn<SpawnFn>());
vi.mock('child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('child_process')>()),
  spawn: spawnMock
}));

// Every program is "on PATH", so the tools take the Windows path on any machine.
vi.mock('../src/executor/command-path.js', async () => {
  const { fakeExecutablePath } = await import('./helpers/fake-path.js');
  return { resolveWindowsCommand: async (command: string) => fakeExecutablePath(command) };
});
vi.mock('../src/executor/work-dir.js', async (importOriginal) => {
  const { fakeWithWorkDirectory } = await import('./helpers/fake-path.js');
  return { ...(await importOriginal<typeof import('../src/executor/work-dir.js')>()), withWorkDirectory: fakeWithWorkDirectory };
});

import { fakeExecutablePath } from './helpers/fake-path.js';
import { setScope } from '../src/config.js';
import { ffufScan, ffufSchema } from '../src/tools/web/ffuf.js';
import { nucleiScan, nucleiSchema } from '../src/tools/web/nuclei.js';

/** The arguments the given program was spawned with, if it was. */
const argsOf = (command: string): readonly string[] | undefined =>
  spawnMock.mock.calls.find(([spawned]) => spawned === fakeExecutablePath(command))?.[1];

/** The value that follows `flag` in `args`. */
const valueAfter = (args: readonly string[] | undefined, flag: string): string | undefined =>
  args?.[args.indexOf(flag) + 1];

beforeEach(() => {
  spawnMock.mockReset();
  spawnMock.mockImplementation(() => fakeChild());
  setScope(['example.com']);
});

afterEach(() => {
  setScope([]);
});

describe('ffuf wordlists', () => {
  const ffuf = (wordlist: string) =>
    ffufScan(ffufSchema.parse({ url: 'https://example.com/FUZZ', wordlist }));

  it.each([
    '/mnt/c/Users/someone/.aws/credentials',
    '/etc/passwd',
    '/home/kali/.ssh/id_rsa',
    '~/.ssh/id_rsa',
    'C:\\Users\\someone\\secrets.txt',
    '/usr/share/seclists/../../../etc/passwd',
    '/usr/share/seclists/./Discovery/x.txt',
    '/usr/share/seclists//x.txt',
    '/usr/share/wordlists/x.txt:HOST',
    '/usr/share/seclists/a.txt,/etc/shadow',
    '/usr/share/seclists/',
    '/usr/share/wordlists/rock you.txt',
    '/usr/share/wordlists/x\u007f.txt',
    '/usr/share/seclistsX/x.txt',
    'constructor',
    'toString',
    '-',
    ''
  ])('refuses %j without spawning', async (wordlist) => {
    const result = await ffuf(wordlist);

    expect(result.success).toBe(false);
    expect(result.error).toMatch(/^Invalid wordlist/);
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('maps a built-in name to its file', async () => {
    await ffuf('big');

    expect(valueAfter(argsOf('ffuf'), '-w')).toBe('/usr/share/seclists/Discovery/Web-Content/big.txt');
  });

  it('accepts a file under an allowed directory as given', async () => {
    await ffuf('/usr/share/wordlists/dirb/common.txt');

    expect(valueAfter(argsOf('ffuf'), '-w')).toBe('/usr/share/wordlists/dirb/common.txt');
  });

  it('runs ffuf in WSL when it is installed there, since the wordlists are Linux paths', async () => {
    spawnMock.mockImplementation((_command, args) =>
      args.includes('which') ? fakeChild(0, '/usr/bin/ffuf\n') : fakeChild());

    await ffuf('common');

    const ffufInWsl = spawnMock.mock.calls
      .filter(([command]) => command === fakeExecutablePath('wsl'))
      .map(([, args]) => args)
      .find(args => args[args.indexOf('--') + 1] === 'ffuf');
    expect(valueAfter(ffufInWsl, '-w')).toBe('/usr/share/seclists/Discovery/Web-Content/common.txt');
    expect(argsOf('ffuf')).toBeUndefined();
  });
});

describe('ffuf URLs', () => {
  const ffuf = (url: string) => ffufScan(ffufSchema.parse({ url }));

  it.each([
    'https://FUZZ@example.com/',
    'https://user:FUZZ@example.com/x',
    'https://FUZZ.example.com/',
    'https://example.com/#FUZZ',
    'https://example.com/',
    'example.com/FUZZ',
    'file:///FUZZ',
    'ftp://example.com/FUZZ'
  ])('refuses %j without spawning', async (url) => {
    const result = await ffuf(url);

    expect(result.success).toBe(false);
    expect(result.error).toMatch(/^Invalid url/);
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it.each([
    'https://evil.test/FUZZ',
    'https://evil.test/?u=https://example.com/FUZZ'
  ])('checks the scope on the URL\'s own host: %j', async (url) => {
    const result = await ffuf(url);

    expect(result.success).toBe(false);
    expect(result.error).toBe('Target evil.test is not in scope. Use vanguard_set_scope to add it.');
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('passes ffuf the normalized URL whose host was checked', async () => {
    await ffuf('HTTPS://Example.COM/api/FUZZ?q=FUZZ');

    expect(valueAfter(argsOf('ffuf'), '-u')).toBe('https://example.com/api/FUZZ?q=FUZZ');
  });
});

describe('nuclei templates', () => {
  const nuclei = (templates: string[]) =>
    nucleiScan(nucleiSchema.parse({ target: 'https://example.com', templates }));

  it.each([
    '/etc/passwd',
    '/home/kali/Downloads/evil.yaml',
    '../evil.yaml',
    'http/../../evil.yaml',
    './evil.yaml',
    'http//evil.yaml',
    'https://evil.test/t.yaml',
    'C:\\Users\\someone\\evil.yaml',
    'a.yaml,/tmp/b.yaml',
    '-code',
    ''
  ])('refuses %j without spawning', async (template) => {
    const result = await nuclei(['http/cves/', template]);

    expect(result.success).toBe(false);
    expect(result.error).toMatch(/^Invalid template/);
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('passes paths inside the templates directory to -t', async () => {
    await nuclei(['http/cves/', 'http/cves/2021/CVE-2021-44228.yaml']);

    const args = argsOf('nuclei') ?? [];
    const templates = args.flatMap((arg, i) => (args[i - 1] === '-t' ? [arg] : []));
    expect(templates).toEqual(['http/cves/', 'http/cves/2021/CVE-2021-44228.yaml']);
  });
});

describe('failed runs are reported, not read as empty results', () => {
  const failing = (program: string) => spawnMock.mockImplementation((command) =>
    command === fakeExecutablePath(program) ? fakeChild(125) : fakeChild());

  it('nuclei returns success: false when it fails without output', async () => {
    failing('nuclei');

    const result = await nucleiScan(nucleiSchema.parse({ target: 'https://example.com' }));

    expect(result).toMatchObject({ success: false, results: [], error: 'nuclei execution failed' });
  });

  it('the Windows ffuf says where it looks for /usr/share wordlists when it fails', async () => {
    failing('ffuf');

    const result = await ffufScan(ffufSchema.parse({ url: 'https://example.com/FUZZ' }));

    expect(result.success).toBe(false);
    expect(result.error).toContain('ffuf execution failed');
    expect(result.error).toContain('reads /usr/share/... wordlists from the root of the temp folder');
  });
});
