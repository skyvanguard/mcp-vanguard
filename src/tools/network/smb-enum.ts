import { z } from 'zod';
import { isInScope, getConfig } from '../../config.js';
import { executeWSL, checkWSLCommandExists } from '../../executor/wsl.js';
import { toCommandTarget, HOST_OR_IP } from '../../utils/target.js';

export const smbEnumSchema = z.object({
  target: z.string().describe('Target IP or hostname'),
  username: z.string().default('').describe('Username for authentication (empty for null session)'),
  password: z.string().default('').describe('Password for authentication'),
  timeout: z.number().default(120000).describe('Timeout in milliseconds')
});

export type SmbEnumInput = z.infer<typeof smbEnumSchema>;

interface SmbShare {
  name: string;
  type: string;
  comment?: string;
}

interface SmbEnumResult {
  readonly shares: readonly SmbShare[];
}

const NO_SHARES: SmbEnumResult = Object.freeze({ shares: Object.freeze([]) });

/**
 * List a host's SMB shares with smbclient.
 *
 * enum4linux is deliberately not used: the classic Perl script builds shell
 * command lines from the user name, the password, and the workgroup and
 * share names the target itself reports, so a hostile SMB server could run
 * commands on this machine.
 */
export async function smbEnum(input: SmbEnumInput): Promise<{
  success: boolean;
  target: string;
  result: SmbEnumResult;
  error?: string;
}> {
  const { target, username, password, timeout } = input;

  const checked = toCommandTarget(target, HOST_OR_IP);
  if (!checked.ok) {
    return { success: false, target, result: NO_SHARES, error: checked.error };
  }
  const host = checked.value;

  // smbclient splits --user= at the first %, so a % in the user name would
  // move the rest of it into the password.
  if (/[%\x00-\x1f]/.test(username)) {
    return { success: false, target, result: NO_SHARES, error: 'Invalid username: it cannot contain % or control characters' };
  }

  // Checked here so that no later error can repeat the password.
  if (/[\x00-\x1f]/.test(password)) {
    return { success: false, target, result: NO_SHARES, error: 'Invalid password: it cannot contain control characters' };
  }

  if (!isInScope(host)) {
    return {
      success: false,
      target,
      result: NO_SHARES,
      error: `Target ${host} is not in scope. Use vanguard_set_scope first.`
    };
  }

  const config = getConfig();
  if (!config.wslEnabled) {
    return { success: false, target, result: NO_SHARES, error: 'WSL required for SMB enumeration' };
  }

  if (!(await checkWSLCommandExists('smbclient'))) {
    return { success: false, target, result: NO_SHARES, error: 'smbclient not found in WSL. Install: apt install smbclient' };
  }

  // Each option is one argv entry in `--name=value` form, so no value can be
  // read as another option.
  const auth = smbAuth(username, password);
  const result = await executeWSL('smbclient', [`--list=${host}`, auth.arg], { timeout, env: auth.env });

  const shares = parseSmbShares(result.stdout);

  // A refused logon exits 1 with `session setup failed: NT_STATUS_LOGON_FAILURE`
  // on stdout, and a refused connection with the error on stderr.
  if (!result.success && shares.length === 0) {
    const error = result.stderr.trim() || result.stdout.trim() || (result.timedOut ? 'smbclient timed out' : 'smbclient failed');
    return { success: false, target, result: NO_SHARES, error };
  }

  return { success: true, target, result: { shares } };
}

/**
 * How smbclient gets the credentials. The password is not an argument: every
 * process in the distro can read a command line, so it goes in PASSWD, which
 * smbclient reads when --user gives no password. An empty password is no
 * secret, and an empty variable does not reach WSL, so that one stays in
 * --user. Without a user name the listing is anonymous and any password is
 * ignored.
 */
function smbAuth(username: string, password: string): { arg: string; env?: Record<string, string> } {
  if (username === '') return { arg: '--no-pass' };
  if (password === '') return { arg: `--user=${username}%` };
  return { arg: `--user=${username}`, env: { PASSWD: password } };
}

function parseSmbShares(output: string): SmbShare[] {
  const shares: SmbShare[] = [];
  const lines = output.split('\n');

  for (const line of lines) {
    const match = line.match(/^\s+(\S+)\s+(Disk|IPC|Printer)\s*(.*)/);
    if (match) {
      shares.push({
        name: match[1],
        type: match[2],
        comment: match[3]?.trim() || undefined
      });
    }
  }

  return shares;
}
