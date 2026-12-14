import { getConfig } from '../config.js';
import { auditLogger } from '../utils/audit.js';
import { isAllowedCommand } from './allowlist.js';
import { resolveWindowsCommand } from './command-path.js';
import { type ExecutionResult, type ProcessOptions, notStarted, runProcess } from './process.js';
import { NO_WORK_DIRECTORY, withWorkDirectory } from './work-dir.js';

// Fixed at build time, with no shells or interpreters (bash, sh, python):
// they would run whatever their arguments say, which defeats the allowlist.
// Each program here takes only arguments its tool has checked; see the tool
// before adding one. Not here either: enum4linux, which builds shell command
// lines from values the target reports.
const WSL_COMMAND_ALLOWLIST: ReadonlySet<string> = new Set([
  'nmap', 'ffuf', 'nuclei', 'whois', 'dig', 'host',
  'curl', 'wget', 'ping', 'traceroute', 'which', 'echo',
  'john', 'cewl', 'searchsploit', 'ssh-audit', 'smbclient',
  'ldapsearch', 'snmpwalk', 'arp-scan', 'helm', 'cat'
]);

export function getWSLAllowlist(): string[] {
  return [...WSL_COMMAND_ALLOWLIST];
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
 * The Windows environment that carries `env` to the Linux program. wsl.exe
 * passes on only the variables that WSLENV names; `/u` shares a variable
 * from Windows to WSL and not back. Windows has no empty variables, so an
 * empty value does not arrive.
 */
function toWslEnvironment(env: Record<string, string>): Record<string, string> {
  const names = Object.keys(env);
  // An inherited entry for one of these names could carry other flags, such
  // as `/p`, which rewrites the value as a path.
  const inherited = (process.env.WSLENV ?? '')
    .split(':')
    .filter(entry => entry !== '' && !names.includes(entry.split('/')[0]));
  return { ...env, WSLENV: [...inherited, ...names.map(name => `${name}/u`)].join(':') };
}

/**
 * Run an allowlisted program inside a WSL distro.
 *
 * `wsl --exec` starts the program without a Linux shell, so each argument
 * arrives as one literal argv entry: `$(...)`, backticks, `;` and the like
 * in a target are never interpreted. Do not go back to `-- bash -c`: that
 * needs POSIX quoting and runs the command line through a shell twice.
 *
 * The program is started through `env -C <work dir> --` (coreutils, not a
 * shell), which enters the run's empty directory or exits with 125 without
 * running it. wsl.exe's own `--cd` and working-directory translation do not
 * fail: they fall back to `/` or the Linux home directory.
 *
 * `env` sets variables for the Linux program (see `toWslEnvironment`). Use
 * it for a secret: every process in the distro can read a command line, but
 * a program's environment only its own user. The names must come from tool
 * code, never from a caller: a name such as LD_PRELOAD changes what runs.
 */
export async function executeWSL(
  command: string,
  args: string[] = [],
  options: {
    timeout?: number;
    env?: Record<string, string>;
    distro?: string;
  } = {}
): Promise<ExecutionResult> {
  const config = getConfig();
  const timeout = options.timeout ?? config.timeout;
  const distro = options.distro ?? config.wslDistro;
  const startTime = Date.now();

  if (!isAllowedCommand(command, WSL_COMMAND_ALLOWLIST)) {
    auditLogger.logSecurityEvent('wsl_executor', 'blocked_command', { command });
    return {
      success: false,
      stdout: '',
      stderr: `Command not allowed in WSL: ${command}`,
      exitCode: -1,
      timedOut: false
    };
  }

  const env = options.env ?? {};
  const badName = Object.keys(env).find(name => !ENV_NAME.test(name) || name.toUpperCase() === 'WSLENV');
  // spawn refuses a NUL in a value, with an error that repeats the value.
  const badValue = Object.keys(env).find(name => env[name].includes('\0'));
  if (badName !== undefined || badValue !== undefined) {
    return {
      success: false,
      stdout: '',
      stderr: badName !== undefined
        ? `Invalid environment variable name for WSL: ${badName}`
        : `Invalid value for the WSL environment variable ${badValue}: it cannot contain a NUL byte`,
      exitCode: -1,
      timedOut: false
    };
  }

  return runWsl(
    linuxWorkDir => ['-d', distro, '--exec', 'env', '-C', linuxWorkDir, '--', command, ...args],
    {
      env: Object.keys(env).length > 0 ? toWslEnvironment(env) : undefined,
      timeout,
      auditName: `wsl:${command}`,
      auditArgs: args,
      startTime
    }
  );
}

/**
 * Start wsl.exe by its absolute path from PATH (see `resolveWindowsCommand`)
 * in a new empty directory (see `withWorkDirectory`), with the arguments
 * `buildArgs` makes from that directory's Linux path.
 */
async function runWsl(
  buildArgs: (linuxWorkDir: string) => string[],
  options: Omit<ProcessOptions, 'cwd'>
): Promise<ExecutionResult> {
  const wsl = await resolveWindowsCommand('wsl');
  if (!wsl) {
    return notStarted('WSL not found: wsl.exe is not on PATH', options);
  }

  const run = await withWorkDirectory(cwd =>
    runProcess(wsl, buildArgs(convertWindowsPathToWSL(cwd)), { ...options, cwd }));
  return run.ok ? run.value : notStarted(NO_WORK_DIRECTORY, options);
}

export async function checkWSLAvailable(): Promise<boolean> {
  const result = await runWsl(() => ['--list', '--quiet'], {
    timeout: getConfig().timeout,
    auditName: 'wsl:--list',
    auditArgs: ['--quiet'],
    startTime: Date.now()
  });
  return result.success;
}

export async function checkWSLDistroAvailable(distro: string): Promise<boolean> {
  const result = await executeWSL('echo', ['ok'], { distro });
  return result.success && result.stdout.includes('ok');
}

export async function checkWSLCommandExists(
  command: string,
  distro?: string
): Promise<boolean> {
  const config = getConfig();
  const targetDistro = distro ?? config.wslDistro;

  const result = await executeWSL('which', [command], { distro: targetDistro });
  return result.success && result.stdout.length > 0;
}

export function convertWindowsPathToWSL(windowsPath: string): string {
  const normalizedPath = windowsPath.replace(/\\/g, '/');

  const driveMatch = normalizedPath.match(/^([a-zA-Z]):/);
  if (driveMatch) {
    const driveLetter = driveMatch[1].toLowerCase();
    const restOfPath = normalizedPath.slice(2);
    return `/mnt/${driveLetter}${restOfPath}`;
  }

  return normalizedPath;
}

export function convertWSLPathToWindows(wslPath: string): string {
  const mntMatch = wslPath.match(/^\/mnt\/([a-z])\//);
  if (mntMatch) {
    const driveLetter = mntMatch[1].toUpperCase();
    const restOfPath = wslPath.slice(7).replace(/\//g, '\\');
    return `${driveLetter}:\\${restOfPath}`;
  }

  return wslPath;
}
