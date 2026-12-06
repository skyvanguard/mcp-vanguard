import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { z } from 'zod';
import { getConfig } from '../../config.js';
import { executeWSL, checkWSLCommandExists, convertWindowsPathToWSL } from '../../executor/wsl.js';
import { auditLogger, AuditLevel } from '../../utils/audit.js';
import { isWordlistPath, WORDLIST_DIRECTORIES } from '../../utils/wordlist.js';

export const hashCrackSchema = z.object({
  hash: z.string().describe('Hash to crack'),
  format: z.string().optional().describe('John format name (e.g., "raw-md5", "bcrypt"). Auto-detected if omitted.'),
  wordlist: z.string().default('/usr/share/wordlists/rockyou.txt')
    .describe(`Wordlist file in WSL, under ${WORDLIST_DIRECTORIES}`),
  timeout: z.number().default(60000).describe('Timeout in milliseconds (default 60s)'),
});

export type HashCrackInput = z.infer<typeof hashCrackSchema>;

export interface HashCrackResult {
  success: boolean;
  hash: string;
  cracked: boolean;
  password?: string;
  format?: string;
  error?: string;
}

const TOOL_NAME = 'vanguard_hash_crack';
const TEMP_DIR_PREFIX = 'mcp-vanguard-hash-';
const SHOW_TIMEOUT_MS = 10000;
const CLEANUP_RETRIES = 3;

// A John format name (raw-md5, bcrypt, nt, dynamic_0), passed as `--format=<name>`.
const JOHN_FORMAT = /^[A-Za-z0-9][A-Za-z0-9_-]*$/;

export async function hashCrack(input: HashCrackInput): Promise<HashCrackResult> {
  const { hash } = input;
  const config = getConfig();

  if (!config.wslEnabled) {
    return { success: false, hash, cracked: false, error: 'WSL is not enabled. John the Ripper requires WSL.' };
  }

  if (/[\r\n]/.test(hash)) {
    return { success: false, hash, cracked: false, error: 'Hash must be a single line' };
  }

  if (input.format !== undefined && !JOHN_FORMAT.test(input.format)) {
    return { success: false, hash, cracked: false, error: 'Invalid format: give a John format name such as raw-md5 or bcrypt' };
  }

  // john reads every line of the wordlist, so it must be a wordlist, not any local file.
  if (!isWordlistPath(input.wordlist)) {
    return { success: false, hash, cracked: false, error: `Invalid wordlist: use a file under ${WORDLIST_DIRECTORIES}` };
  }

  const available = await checkWSLCommandExists('john');
  if (!available) {
    return { success: false, hash, cracked: false, error: 'John the Ripper not found in WSL. Install with: sudo apt install john' };
  }

  let workDir: string | undefined;
  try {
    workDir = await mkdtemp(join(tmpdir(), TEMP_DIR_PREFIX));
    return await crackInDirectory(workDir, input);
  } catch (err) {
    return {
      success: false,
      hash,
      cracked: false,
      error: err instanceof Error ? err.message : 'Hash cracking failed',
    };
  } finally {
    if (workDir) {
      await removeTempDirectory(workDir);
    }
  }
}

async function crackInDirectory(workDir: string, input: HashCrackInput): Promise<HashCrackResult> {
  const { hash, format, wordlist, timeout } = input;
  const localHashFile = join(workDir, 'hash.txt');
  const wslHashFile = convertWindowsPathToWSL(localHashFile);

  // WSL reaches Windows files through /mnt/<drive>; a UNC temp path has no such mount.
  if (process.platform === 'win32' && !wslHashFile.startsWith('/mnt/')) {
    return { success: false, hash, cracked: false, error: 'The temporary folder is not on a local drive that WSL can read. Set TEMP to a local drive.' };
  }

  // Written from Node rather than through a shell, so the hash is only ever
  // file content, never part of a command line.
  await writeFile(localHashFile, `${hash}\n`, { encoding: 'utf8', mode: 0o600 });

  const args = ['--wordlist=' + wordlist];
  if (format) args.push(`--format=${format}`);
  args.push(wslHashFile);

  const result = await executeWSL('john', args, { timeout });
  const output = `${result.stdout}\n${result.stderr}`;

  if (result.timedOut) {
    return { success: false, hash, cracked: false, error: `John the Ripper timed out after ${timeout} ms` };
  }
  if (output.includes('No password hashes loaded')) {
    return { success: false, hash, cracked: false, error: 'Invalid hash format. Try specifying --format.' };
  }
  if (!result.success && !result.stdout) {
    return { success: false, hash, cracked: false, error: result.stderr || 'John the Ripper failed' };
  }

  // john --show reports nothing cracked unless it gets the format the hash was loaded as.
  const loadedFormat = format ?? loadedFormatOf(output);
  const showArgs = loadedFormat ? ['--show', `--format=${loadedFormat}`, wslHashFile] : ['--show', wslHashFile];
  const showResult = await executeWSL('john', showArgs, { timeout: SHOW_TIMEOUT_MS });
  // The hash file has no user name, so john shows a cracked hash as `?:<password>`;
  // other lines (warnings, the count) also contain colons.
  const crackedMatch = (showResult.stdout || '').match(/^\?:(.*)$/m);

  if (crackedMatch) {
    return { success: true, hash, cracked: true, password: crackedMatch[1], format: loadedFormat };
  }

  // A 32-hex-digit hash, for example, loads as LM unless a format says otherwise.
  const notFound = !format && output.includes('but the string is also recognized as')
    ? `Password not found in wordlist. The hash type is ambiguous and john loaded it as ${loadedFormat ?? 'its first guess'}; give format (e.g., raw-md5) to choose another.`
    : 'Password not found in wordlist';
  return { success: true, hash, cracked: false, format: loadedFormat, error: notFound };
}

/** The format john names in its "Loaded 1 password hash (Raw-MD5 [...])" line, if it is a plain name. */
function loadedFormatOf(output: string): string | undefined {
  const name = output.match(/^Loaded \d+ password hash(?:es)?\b.*?\(([^\s,:)[]+)/m)?.[1];
  return name !== undefined && JOHN_FORMAT.test(name) ? name : undefined;
}

/** Best effort: a failed cleanup is logged and must not replace the tool's result. */
async function removeTempDirectory(dir: string): Promise<void> {
  try {
    await rm(dir, { recursive: true, force: true, maxRetries: CLEANUP_RETRIES });
  } catch (err) {
    auditLogger.log({
      level: AuditLevel.WARN,
      tool: TOOL_NAME,
      action: 'temp_cleanup_failed',
      result: 'failure',
      error: err instanceof Error ? err.message : String(err)
    });
  }
}
