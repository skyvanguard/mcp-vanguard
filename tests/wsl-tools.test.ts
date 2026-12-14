import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fakeChild, type SpawnFn } from './helpers/fake-child.js';

// Capture what reaches wsl.exe: these tests check the argv each program gets.
const spawnMock = vi.hoisted(() => vi.fn<SpawnFn>());
vi.mock('child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('child_process')>()),
  spawn: spawnMock
}));
vi.mock('../src/executor/command-path.js', async () => {
  const { fakeExecutablePath } = await import('./helpers/fake-path.js');
  return { resolveWindowsCommand: async (command: string) => fakeExecutablePath(command) };
});
vi.mock('../src/executor/work-dir.js', async (importOriginal) => {
  const { fakeWithWorkDirectory } = await import('./helpers/fake-path.js');
  return { ...(await importOriginal<typeof import('../src/executor/work-dir.js')>()), withWorkDirectory: fakeWithWorkDirectory };
});

import { setScope } from '../src/config.js';
import { getWSLAllowlist } from '../src/executor/wsl.js';
import { reconTools } from '../src/tools/recon/index.js';
import { webTools } from '../src/tools/web/index.js';
import { osintTools } from '../src/tools/osint/index.js';
import { utilsTools } from '../src/tools/utils/index.js';
import { networkTools } from '../src/tools/network/index.js';
import { exploitTools } from '../src/tools/exploit/index.js';
import { cryptoTools } from '../src/tools/crypto/index.js';
import { cloudTools } from '../src/tools/cloud/index.js';
import { containerTools } from '../src/tools/container/index.js';
import { analysisTools } from '../src/tools/analysis/index.js';
import { hashCrack, hashCrackSchema } from '../src/tools/crypto/hash-crack.js';
import { passwordGen, passwordGenSchema } from '../src/tools/crypto/password-gen.js';
import { exploitSearch, exploitSearchSchema } from '../src/tools/exploit/exploit-search.js';
import { sshAudit, sshAuditSchema } from '../src/tools/network/ssh-audit.js';
import { smbEnum, smbEnumSchema } from '../src/tools/network/smb-enum.js';
import { ldapEnum, ldapEnumSchema } from '../src/tools/network/ldap-enum.js';
import { snmpEnum, snmpEnumSchema } from '../src/tools/network/snmp-enum.js';
import { arpScan, arpScanSchema } from '../src/tools/network/arp-scan.js';
import { helmAudit, helmAuditSchema } from '../src/tools/container/helm-audit.js';

const ALL_TOOLS = [
  ...reconTools, ...webTools, ...osintTools, ...utilsTools, ...networkTools,
  ...exploitTools, ...cryptoTools, ...cloudTools, ...containerTools, ...analysisTools
];

/** Each program run in WSL, with its arguments (what follows `env -C <dir> --`). */
function wslRuns(): Array<{ program: string; args: readonly string[] }> {
  return spawnMock.mock.calls.map(([, argv]) => {
    const start = argv.indexOf('--') + 1;
    return { program: argv[start], args: argv.slice(start + 1) };
  });
}

/** The arguments of every run of `program`, `which` lookups aside. */
const runsOf = (program: string): Array<readonly string[]> =>
  wslRuns().filter(run => run.program === program).map(run => run.args);

/** Programs that ran in WSL, other than the `which` lookups. */
const programsRun = (): string[] => wslRuns().map(run => run.program).filter(program => program !== 'which');

/** Make `program` print `stdout` and exit with `exitCode`; `which` finds every program. */
function respond(outputs: Record<string, { stdout?: string; exitCode?: number }>): void {
  spawnMock.mockImplementation((_file, argv) => {
    const program = argv[argv.indexOf('--') + 1];
    if (program === 'which') return fakeChild(0, `/usr/bin/${argv[argv.length - 1]}\n`);
    const output = outputs[program] ?? {};
    return fakeChild(output.exitCode ?? 0, output.stdout ?? '');
  });
}

beforeEach(() => {
  spawnMock.mockReset();
  respond({});
});

afterEach(() => {
  setScope([]);
  vi.restoreAllMocks();
});

const SRC_DIR = fileURLToPath(new URL('../src/', import.meta.url));

/** Every .ts file under `dir` (readdirSync's own `recursive` needs Node 20.1). */
function typeScriptFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return typeScriptFiles(path);
    return entry.name.endsWith('.ts') ? [path] : [];
  });
}

describe('the WSL allowlist', () => {
  it('holds every program a registered tool declares, and no shell or enum4linux', () => {
    const allowlist = new Set(getWSLAllowlist());
    const declared = ALL_TOOLS.flatMap(tool => tool.wslCommands ?? []);

    expect(declared.filter(command => !allowlist.has(command))).toEqual([]);
    for (const refused of ['bash', 'sh', 'enum4linux', 'python3', 'perl']) {
      expect(allowlist.has(refused)).toBe(false);
    }
  });

  it('holds every program passed to executeWSL, and only helm_audit runs cat', () => {
    const allowlist = new Set(getWSLAllowlist());
    const files = typeScriptFiles(SRC_DIR).map(file => {
      const source = readFileSync(file, 'utf8');
      return {
        file: relative(SRC_DIR, file),
        calls: [...source.matchAll(/(?<!function\s+)\bexecuteWSL\s*[(<]/g)].length,
        programs: [...source.matchAll(/\bexecuteWSL\(\s*'([^']+)'/g)].map(match => match[1])
      };
    });

    // A call whose program is not a string literal could not be checked below.
    expect(files.filter(({ calls, programs }) => calls !== programs.length).map(({ file }) => file)).toEqual([]);
    expect(files.flatMap(({ programs }) => programs).length).toBeGreaterThan(10);
    expect(files.flatMap(({ file, programs }) => programs.filter(p => !allowlist.has(p)).map(p => `${p} (${file})`))).toEqual([]);
    // cat reads any file it is given: only helm_audit, which checks the path, may run it.
    expect(files.filter(({ programs }) => programs.includes('cat')).map(({ file }) => file))
      .toEqual([join('tools', 'container', 'helm-audit.ts')]);
  });

  it('no longer registers container_escape', () => {
    expect(ALL_TOOLS.map(tool => tool.name)).not.toContain('vanguard_container_escape');
  });
});

describe('hash_crack (john)', () => {
  const crack = (input: Record<string, unknown>) => hashCrack(hashCrackSchema.parse({ hash: '5f4dcc3b5aa765d61d8327deb882cf99', ...input }));

  it.each([
    ['format', { format: '--wordlist=/etc/passwd' }],
    ['format', { format: 'raw md5' }],
    ['format', { format: '-raw-md5' }],
    ['wordlist', { wordlist: '/etc/passwd' }],
    ['wordlist', { wordlist: '/home/kali/.ssh/id_rsa' }],
    ['wordlist', { wordlist: '/usr/share/wordlists/../../../etc/shadow' }],
    ['wordlist', { wordlist: '/mnt/c/Users/someone/secrets.txt' }]
  ])('refuses a bad %s before running anything: %j', async (field, input) => {
    const result = await crack(input);

    expect(result.success).toBe(false);
    expect(result.error).toMatch(new RegExp(`^Invalid ${field}`));
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('passes the format and a shared wordlist as single john options', async () => {
    await crack({ format: 'raw-md5' });

    const [crackArgs] = runsOf('john');
    expect(crackArgs.slice(0, 2)).toEqual(['--wordlist=/usr/share/wordlists/rockyou.txt', '--format=raw-md5']);
    expect(crackArgs).toHaveLength(3);
  });

  // Seen with john 1.9.0-jumbo: --show without the format reports "0 password hashes cracked".
  it('shows the result with the format the hash was cracked as', async () => {
    let showCalls = 0;
    spawnMock.mockImplementation((_file, argv) => {
      const program = argv[argv.indexOf('--') + 1];
      if (program === 'which') return fakeChild(0, '/usr/sbin/john\n');
      if (!argv.includes('--show')) return fakeChild(0, 'Loaded 1 password hash (Raw-MD5 [MD5 256/256 AVX2 8x3])\n');
      showCalls++;
      return fakeChild(0, '?:password\n\n1 password hash cracked, 0 left\n');
    });

    const result = await crack({ format: 'raw-md5' });

    const [, showArgs] = runsOf('john');
    expect(showArgs.slice(0, 2)).toEqual(['--show', '--format=raw-md5']);
    expect(showCalls).toBe(1);
    expect(result).toMatchObject({ success: true, cracked: true, password: 'password' });
  });

  it('uses the format john chose when none is given, and says when the hash type was ambiguous', async () => {
    respond({
      john: {
        stdout: [
          'Warning: detected hash type "LM", but the string is also recognized as "Raw-MD5"',
          'Loaded 2 password hashes with no different salts (LM [DES 256/256 AVX2])'
        ].join('\n')
      }
    });

    const result = await crack({});

    const [, showArgs] = runsOf('john');
    expect(showArgs.slice(0, 2)).toEqual(['--show', '--format=LM']);
    expect(result.cracked).toBe(false);
    expect(result.error).toContain('ambiguous and john loaded it as LM');
  });

  it('reads the format name before a colon in the Loaded line', async () => {
    respond({ john: { stdout: 'Loaded 1 password hash (dynamic_0: md5($p) [256/256 AVX2 8x3])\n' } });

    await crack({});

    const [, showArgs] = runsOf('john');
    expect(showArgs.slice(0, 2)).toEqual(['--show', '--format=dynamic_0']);
  });

  it('keeps a cracked password that contains colons', async () => {
    respond({ john: { stdout: 'Loaded 1 password hash (Raw-MD5 [MD5 256/256 AVX2 8x3])\n?:pa:ss\n\n1 password hash cracked, 0 left\n' } });

    const result = await crack({ format: 'raw-md5' });

    expect(result).toMatchObject({ cracked: true, password: 'pa:ss' });
  });
});

describe('password_gen wordlist mode (cewl)', () => {
  const generate = (url: string) => passwordGen(passwordGenSchema.parse({ mode: 'wordlist', url }));

  it.each(['example.com/path', 'ftp://example.com/', 'file:///etc/passwd', '-w/tmp/out', '--offsite'])(
    'refuses %j without running cewl', async (url) => {
      const result = await generate(url);

      expect(result.error).toMatch(/^Invalid url/);
      expect(spawnMock).not.toHaveBeenCalled();
    });

  it('checks the scope on the URL host', async () => {
    setScope(['example.com']);

    const result = await generate('https://evil.test/?next=https://example.com/');

    expect(result.error).toBe('Target evil.test is not in scope. Use vanguard_set_scope to add it.');
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('matches an IPv6 URL host against an IPv6 scope entry', async () => {
    setScope(['::1']);

    await generate('http://[::1]:8080/');

    expect(runsOf('cewl')[0].at(-1)).toBe('http://[::1]:8080/');
  });

  it('passes the normalized URL as the last argument', async () => {
    await generate('https://Example.com/a b');

    expect(runsOf('cewl')).toEqual([['-d', '2', '-m', '6', '-c', 'https://example.com/a%20b']]);
  });

  it('accepts only whole spider depths and word lengths in range', () => {
    expect(passwordGenSchema.safeParse({ mode: 'wordlist', depth: 1.5 }).success).toBe(false);
    expect(passwordGenSchema.safeParse({ mode: 'wordlist', depth: 6 }).success).toBe(false);
    expect(passwordGenSchema.safeParse({ mode: 'wordlist', minWordLength: 0 }).success).toBe(false);
  });
});

describe('exploit_search (searchsploit)', () => {
  const search = (query: string, type = 'all') => exploitSearch(exploitSearchSchema.parse({ query, type }));

  it.each([
    '$(touch /tmp/pwned)',
    '`id`',
    'apache"; id; "',
    'a;b',
    'x|y',
    '-u',
    'apache --nmap /etc/passwd',
    'apache -m 1',
    'a/b',
    '50%',
    'one two three four five six seven eight nine ten eleven'
  ])('refuses %j before running searchsploit or the online search', async (query) => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('no network in tests'));

    const result = await search(query);

    expect(result.error).toMatch(/^Invalid query/);
    expect(spawnMock).not.toHaveBeenCalled();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('passes each word as its own term, after the fixed options', async () => {
    respond({ searchsploit: { stdout: '{"RESULTS_EXPLOIT":[]}' } });

    await search('Apache  2.4.49');

    expect(runsOf('searchsploit')).toEqual([['--json', '-w', 'Apache', '2.4.49']]);
  });

  it('filters by type on the results, instead of passing -t (titles only)', async () => {
    const results = [
      { 'EDB-ID': '1', Title: 'A', Type: 'remote', Platform: 'linux', Date_Published: '', Author: '', Path: '' },
      { 'EDB-ID': '2', Title: 'B', Type: 'webapps', Platform: 'php', Date_Published: '', Author: '', Path: '' }
    ];
    respond({ searchsploit: { stdout: JSON.stringify({ RESULTS_EXPLOIT: results }) } });

    const result = await search('apache', 'webapps');

    expect(runsOf('searchsploit')[0]).not.toContain('-t');
    expect(result.exploits.map(exploit => exploit.id)).toEqual(['EDB-2']);
  });

  it('counts every match, not only those within the limit', async () => {
    const results = ['1', '2', '3'].map(id => (
      { 'EDB-ID': id, Title: id, Type: 'remote', Platform: '', Date_Published: '', Author: '', Path: '' }
    ));
    respond({ searchsploit: { stdout: JSON.stringify({ RESULTS_EXPLOIT: results }) } });

    const result = await exploitSearch(exploitSearchSchema.parse({ query: 'apache', limit: 2 }));

    expect(result.exploits).toHaveLength(2);
    expect(result.totalFound).toBe(3);
  });

  it('says so when text output, which has no type, cannot be filtered by type', async () => {
    respond({ searchsploit: { stdout: 'Apache 2.4.49 - Path Traversal | multiple/webapps/50383.sh\n' } });

    const result = await search('apache', 'remote');

    expect(result.exploits.map(exploit => exploit.path)).toEqual(['multiple/webapps/50383.sh']);
    expect(result.error).toMatch(/not filtered to "remote"/);
  });

  it('accepts only a whole limit from 1 to 200', () => {
    for (const limit of [0, -1, 2.5, 201]) {
      expect(exploitSearchSchema.safeParse({ query: 'apache', limit }).success).toBe(false);
    }
  });
});

describe('ssh_audit (ssh-audit)', () => {
  const audit = (target: string) => sshAudit(sshAuditSchema.parse({ target }));

  it.each(['-oProxyCommand=id', '10.0.0.0/24', 'example.com:22', 'a b'])('refuses target %j', async (target) => {
    const result = await audit(target);

    expect(result.error).toMatch(/^Invalid target/);
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('passes the normalized host and the port', async () => {
    respond({ 'ssh-audit': { stdout: '(gen) banner: SSH-2.0-OpenSSH_9.6' } });

    await audit('Example.COM');
    await sshAudit(sshAuditSchema.parse({ target: 'example.com', port: 2222 }));

    expect(runsOf('ssh-audit')).toEqual([['-p', '22', 'example.com'], ['-p', '2222', 'example.com']]);
  });

  it('accepts only a whole port from 1 to 65535', () => {
    for (const port of [0, 70000, 22.5]) {
      expect(sshAuditSchema.safeParse({ target: 'example.com', port }).success).toBe(false);
    }
  });
});

describe('smb_enum (smbclient)', () => {
  const enumerate = (input: Record<string, unknown>) => smbEnum(smbEnumSchema.parse({ target: 'example.com', ...input }));

  it('refuses an option-like or malformed target', async () => {
    for (const target of ['-L', '--list=evil.test', 'a b']) {
      expect((await enumerate({ target })).error).toMatch(/^Invalid target/);
    }
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('lists shares anonymously with --no-pass', async () => {
    await enumerate({});

    expect(runsOf('smbclient')).toEqual([['--list=example.com', '--no-pass']]);
  });

  /** The environment smbclient was started with (the last spawn is smbclient). */
  const smbclientEnv = (): NodeJS.ProcessEnv => {
    const env = spawnMock.mock.calls.at(-1)?.[2].env;
    if (!env) throw new Error('smbclient was not started');
    return env;
  };

  /** Whether smbclient's Windows environment shares PASSWD with WSL. */
  const sharesPasswd = (): boolean => String(smbclientEnv().WSLENV ?? '').split(':').includes('PASSWD/u');

  it('keeps the password out of the command line, in PASSWD, shared with WSL', async () => {
    await enumerate({ username: 'admin', password: "p'; id; -N" });

    expect(runsOf('smbclient')).toEqual([['--list=example.com', '--user=admin']]);
    expect(spawnMock.mock.calls.flatMap(([, argv]) => argv).join(' ')).not.toContain('id; -N');
    expect(smbclientEnv().PASSWD).toBe("p'; id; -N");
    expect(sharesPasswd()).toBe(true);
  });

  it('refuses a password with control characters, without repeating it', async () => {
    for (const password of ['sekret\0x', 'sekret\nx']) {
      const result = await enumerate({ username: 'admin', password });

      expect(result.error).toBe('Invalid password: it cannot contain control characters');
    }
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('gives an empty password in --user, since an empty variable does not reach WSL', async () => {
    await enumerate({ username: 'guest' });

    expect(runsOf('smbclient')).toEqual([['--list=example.com', '--user=guest%']]);
    expect(sharesPasswd()).toBe(false);
  });

  it('sets no password variable for an anonymous listing', async () => {
    await enumerate({ password: 'ignored' });

    expect(runsOf('smbclient')).toEqual([['--list=example.com', '--no-pass']]);
    expect(sharesPasswd()).toBe(false);
    expect(Object.values(smbclientEnv())).not.toContain('ignored');
  });

  it('never runs enum4linux', async () => {
    await enumerate({ username: 'admin', password: 'x' });

    expect(programsRun()).toEqual(['smbclient']);
  });

  it('reports a failed listing instead of success with no shares', async () => {
    respond({ smbclient: { exitCode: 1 } });

    const result = await enumerate({});

    expect(result.success).toBe(false);
  });

  // smbclient 4.25 with a wrong password: exit 1, the error on stdout, nothing on stderr.
  it('reports a refused logon that smbclient prints on stdout', async () => {
    respond({ smbclient: { exitCode: 1, stdout: 'session setup failed: NT_STATUS_LOGON_FAILURE\n' } });

    const result = await enumerate({ username: 'admin', password: 'wrong' });

    expect(result).toMatchObject({ success: false, error: 'session setup failed: NT_STATUS_LOGON_FAILURE' });
  });

  it('parses the share table smbclient prints', async () => {
    const listing = [
      '',
      '\tSharename       Type      Comment',
      '\t---------       ----      -------',
      '\tpub             Disk      Public files',
      '\tIPC$            IPC       IPC Service (Samba 4.25.1-Debian-4.25.1+dfsg-1)',
      'SMB1 disabled -- no workgroup available',
      ''
    ].join('\n');
    respond({ smbclient: { stdout: listing } });

    const result = await enumerate({});

    expect(result.success).toBe(true);
    expect(result.result.shares).toEqual([
      { name: 'pub', type: 'Disk', comment: 'Public files' },
      { name: 'IPC$', type: 'IPC', comment: 'IPC Service (Samba 4.25.1-Debian-4.25.1+dfsg-1)' }
    ]);
  });

  it('refuses a user name with %, which smbclient would split into the password', async () => {
    const result = await enumerate({ username: 'admin%guess', password: 'x' });

    expect(result.error).toMatch(/^Invalid username/);
    expect(spawnMock).not.toHaveBeenCalled();
  });
});

describe('ldap_enum (ldapsearch)', () => {
  const enumerate = (input: Record<string, unknown>) => ldapEnum(ldapEnumSchema.parse({ target: 'example.com', ...input }));

  it('refuses an option-like base DN or target', async () => {
    expect((await enumerate({ baseDn: '-H ldap://evil.test' })).error).toMatch(/^Invalid baseDn/);
    expect((await enumerate({ target: '-x' })).error).toMatch(/^Invalid target/);
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('uses ldaps:// on ports 636 and 3269 and brackets an IPv6 address', async () => {
    await enumerate({ baseDn: 'dc=example,dc=com', port: 636 });
    await enumerate({ baseDn: 'dc=example,dc=com', port: 3269 });
    await enumerate({ target: '::1', baseDn: 'dc=example,dc=com' });

    const servers = runsOf('ldapsearch').map(args => args[args.indexOf('-H') + 1]);
    expect(servers).toEqual(['ldaps://example.com:636', 'ldaps://example.com:3269', 'ldap://[::1]:389']);
  });

  it('uses a naming context the server reports only if it is a plain DN', async () => {
    respond({ ldapsearch: { stdout: 'namingContexts: -H ldap://evil.test\n' } });
    const refused = await enumerate({});

    expect(refused.error).toBe('Could not determine base DN. Provide baseDn parameter.');
    expect(runsOf('ldapsearch')).toHaveLength(1);

    spawnMock.mockReset();
    respond({ ldapsearch: { stdout: 'namingContexts: dc=example,dc=com\n' } });
    await enumerate({});

    const [, search] = runsOf('ldapsearch');
    expect(search[search.indexOf('-b') + 1]).toBe('dc=example,dc=com');
  });

  it('decodes a base64 naming context and checks the decoded DN', async () => {
    const encode = (dn: string) => Buffer.from(dn, 'utf8').toString('base64');
    respond({ ldapsearch: { stdout: `namingContexts:: ${encode('-H ldap://evil.test')}\nnamingContexts:: ${encode('dc=ejemplo,dc=com')}\n` } });

    const result = await enumerate({});

    expect(result.namingContexts).toEqual(['dc=ejemplo,dc=com']);
    const [, search] = runsOf('ldapsearch');
    expect(search[search.indexOf('-b') + 1]).toBe('dc=ejemplo,dc=com');
  });
});

describe('snmp_enum (snmpwalk)', () => {
  const walk = (input: Record<string, unknown>) => snmpEnum(snmpEnumSchema.parse({ target: 'example.com', ...input }));

  it.each(['-Ox', '1.3 6', 'x;id', ''])('refuses oid %j', async (oid) => {
    const result = await walk({ oid });

    expect(result.error).toMatch(/^Invalid oid/);
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('passes the normalized agent and the OID as the last arguments', async () => {
    await walk({ oid: 'SNMPv2-MIB::sysDescr.0' });
    await walk({ target: '::1' });

    expect(runsOf('snmpwalk')).toEqual([
      ['-v2c', '-c', 'public', 'example.com', 'SNMPv2-MIB::sysDescr.0'],
      ['-v2c', '-c', 'public', 'udp6:[::1]', '1.3.6.1.2.1']
    ]);
  });
});

describe('arp_scan (arp-scan)', () => {
  const scan = (input: Record<string, unknown>) => arpScan(arpScanSchema.parse(input));

  it.each([
    [{ target: 'example.com' }, /^Invalid target/],
    [{ target: '-l' }, /^Invalid target/],
    [{ target: 'fe80::1' }, /^Invalid target: arp-scan takes IPv4/],
    [{ target: '192.168.1.0/24', interface: '-I' }, /^Invalid interface/],
    [{ target: '192.168.1.0/24', interface: 'eth0;id' }, /^Invalid interface/],
    [{ target: '192.168.1.0/24', interface: 'averyveryverylong0' }, /^Invalid interface/]
  ])('refuses %j', async (input, error) => {
    const result = await scan(input);

    expect(result.error).toMatch(error);
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('passes the range or --localnet, and the interface as one --interface= argument', async () => {
    setScope(['192.168.1.0/24', 'localnet']);

    await scan({ target: '192.168.1.0/24', interface: 'eth0' });
    await scan({ target: 'localnet' });

    expect(runsOf('arp-scan')).toEqual([['192.168.1.0/24', '--interface=eth0'], ['--localnet']]);
  });

  it('runs --localnet only when the scope lists localnet', async () => {
    setScope(['192.168.1.0/24']);

    const result = await scan({ target: 'localnet' });

    expect(result.error).toMatch(/not in scope/);
    expect(programsRun()).toEqual([]);
  });
});

describe('helm_audit (helm, cat)', () => {
  const audit = (input: Record<string, unknown>) => helmAudit(helmAuditSchema.parse(input));

  it.each([
    [{ chart: '--post-renderer=/bin/sh' }, /^Invalid chart/],
    [{ chart: '-n' }, /^Invalid chart/],
    [{ chart: 'https://evil.test/chart.tgz' }, /^Invalid chart/],
    [{ chart: 'oci://registry.test/chart' }, /^Invalid chart/],
    [{ values: '/etc/passwd' }, /^Invalid values/],
    [{ values: 'values.yaml' }, /^Invalid values/],
    [{ values: '/home/kali/../../root/.kube/config.yaml' }, /^Invalid values/],
    [{ values: '-n.yaml' }, /^Invalid values/]
  ])('refuses %j', async (input, error) => {
    const result = await audit(input);

    expect(result.error).toMatch(error);
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('templates a chart directory, asks for release values only by release name, and reads a values file', async () => {
    await audit({ chart: '/home/kali/charts/web', values: '/home/kali/charts/web/values.yaml' });

    expect(runsOf('helm')).toEqual([['template', 'audit-check', '/home/kali/charts/web', '--dry-run']]);
    expect(runsOf('cat')).toEqual([['--', '/home/kali/charts/web/values.yaml']]);

    spawnMock.mockReset();
    respond({});
    await audit({ chart: 'my-release' });

    expect(runsOf('helm')).toEqual([
      ['template', 'audit-check', 'my-release', '--dry-run'],
      ['get', 'values', 'my-release', '-a']
    ]);
  });
});
