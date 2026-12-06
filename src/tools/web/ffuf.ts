import { posix } from 'node:path';
import { z } from 'zod';
import { isInScope } from '../../config.js';
import { executeWindows, checkCommandExists } from '../../executor/windows.js';
import { executeWSL, checkWSLCommandExists } from '../../executor/wsl.js';
import { getConfig } from '../../config.js';

export const ffufSchema = z.object({
  url: z.string().describe('Target URL with the FUZZ keyword in its path or query (e.g., https://example.com/FUZZ)'),
  wordlist: z.string().default('common')
    .describe('Wordlist: common, big, directories, api, or a file under /usr/share/seclists/ or /usr/share/wordlists/ (Linux paths, so ffuf runs in WSL when it is installed there)'),
  method: z.enum(['GET', 'POST', 'PUT', 'DELETE']).default('GET'),
  extensions: z.string().optional().describe('File extensions to add (e.g., "php,html,js")'),
  filterCodes: z.string().default('404').describe('HTTP status codes to filter out'),
  matchCodes: z.string().optional().describe('HTTP status codes to match'),
  threads: z.number().default(40).describe('Number of concurrent threads'),
  timeout: z.number().default(300000).describe('Timeout in milliseconds'),
  headers: z.record(z.string(), z.string()).optional().describe('Custom headers'),
  data: z.string().optional().describe('POST data (use FUZZ keyword)')
});

export type FfufInput = z.infer<typeof ffufSchema>;

interface FfufResult {
  url: string;
  status: number;
  length: number;
  words: number;
  lines: number;
  redirectLocation?: string;
}

const BUILTIN_WORDLISTS: Readonly<Record<string, string>> = {
  'common': '/usr/share/seclists/Discovery/Web-Content/common.txt',
  'big': '/usr/share/seclists/Discovery/Web-Content/big.txt',
  'directories': '/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt',
  'api': '/usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt'
};

// ffuf sends every line of the wordlist to the target and the results echo
// them back, so a wordlist from anywhere else (~/.aws/credentials, /mnt/c/...)
// would hand a local file to the target and to the caller. Hence one file,
// under the standard wordlist directories, in plain characters: ffuf splits
// `-w` on commas and reads `path:KEYWORD`, so neither `,` nor `:` may pass.
const WORDLIST_PATH = /^\/usr\/share\/(?:seclists|wordlists)\/[A-Za-z0-9._+/-]*[A-Za-z0-9._+-]$/;

// Shown when the Windows ffuf fails: it reads a Linux path such as
// /usr/share/seclists/... from the root of the drive it runs on, which is
// the drive of the user's temp folder (see withWorkDirectory).
const WINDOWS_WORDLIST_HINT =
  'If ffuf could not open the wordlist: the Windows ffuf reads /usr/share/... wordlists from the root of the temp folder\'s drive (for example C:\\usr\\share\\seclists\\). Install ffuf in WSL to use the Linux wordlists.';

const FUZZ_KEYWORD = 'FUZZ';

const INVALID_URL = 'Invalid url: expected an http(s) URL with FUZZ in its path or query (e.g., https://example.com/FUZZ)';
const INVALID_WORDLIST =
  'Invalid wordlist: use common, big, directories, api, or a file under /usr/share/seclists/ or /usr/share/wordlists/';

export async function ffufScan(input: FfufInput): Promise<{
  success: boolean;
  url: string;
  results: FfufResult[];
  stats?: {
    requestsSent: number;
    duration: number;
  };
  error?: string;
}> {
  const { url, wordlist } = input;

  const resolved = resolveFfufUrl(url);
  if (!resolved) {
    return { success: false, url, results: [], error: INVALID_URL };
  }

  if (!isInScope(resolved.host)) {
    return {
      success: false,
      url,
      results: [],
      error: `Target ${resolved.host} is not in scope. Use vanguard_set_scope to add it.`
    };
  }

  const wordlistPath = resolveWordlist(wordlist);
  if (!wordlistPath) {
    return { success: false, url, results: [], error: INVALID_WORDLIST };
  }

  // ffuf gets the URL whose host was checked and the wordlist's full path.
  const checkedInput: FfufInput = { ...input, url: resolved.value, wordlist: wordlistPath };

  // WSL first: the wordlists are Linux paths. A Windows ffuf reads
  // /usr/share/... from the root of the current drive.
  const config = getConfig();
  if (config.wslEnabled && await checkWSLCommandExists('ffuf')) {
    return runFfufWSL(checkedInput);
  }

  if (await checkCommandExists('ffuf')) {
    return runFfufWindows(checkedInput);
  }

  return {
    success: false,
    url,
    results: [],
    error: 'ffuf not found. Install it on Windows or WSL.'
  };
}

async function runFfufWindows(input: FfufInput): Promise<{
  success: boolean;
  url: string;
  results: FfufResult[];
  stats?: { requestsSent: number; duration: number };
  error?: string;
}> {
  const args = buildFfufArgs(input);

  const startTime = Date.now();
  const result = await executeWindows('ffuf', args, { timeout: input.timeout });

  if (!result.success && !result.stdout) {
    return {
      success: false,
      url: input.url,
      results: [],
      error: `${result.stderr || 'ffuf execution failed'}\n${WINDOWS_WORDLIST_HINT}`
    };
  }

  const { results, requestsSent } = parseFfufJsonOutput(result.stdout);

  return {
    success: true,
    url: input.url,
    results,
    stats: {
      requestsSent,
      duration: Date.now() - startTime
    }
  };
}

async function runFfufWSL(input: FfufInput): Promise<{
  success: boolean;
  url: string;
  results: FfufResult[];
  stats?: { requestsSent: number; duration: number };
  error?: string;
}> {
  const args = buildFfufArgs(input);

  const startTime = Date.now();
  const result = await executeWSL('ffuf', args, { timeout: input.timeout });

  if (!result.success && !result.stdout) {
    return {
      success: false,
      url: input.url,
      results: [],
      error: result.stderr || 'ffuf execution failed'
    };
  }

  const { results, requestsSent } = parseFfufJsonOutput(result.stdout);

  return {
    success: true,
    url: input.url,
    results,
    stats: {
      requestsSent,
      duration: Date.now() - startTime
    }
  };
}

/**
 * The URL to hand ffuf and the host to check against the scope.
 *
 * ffuf gets the normalized `href`, so the host it connects to is the one
 * that was checked. FUZZ must sit in the path or query: in the user name or
 * password, a word such as `evil.test/?` would move the request to another
 * host, and in the host name the URL parser lowercases it away.
 */
function resolveFfufUrl(raw: string): { value: string; host: string } | undefined {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return undefined;
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') return undefined;
  if (url.username.includes(FUZZ_KEYWORD) || url.password.includes(FUZZ_KEYWORD)) return undefined;
  if (!`${url.pathname}${url.search}`.includes(FUZZ_KEYWORD)) return undefined;

  return { value: url.href, host: url.hostname };
}

/**
 * The full path of a built-in wordlist name, or `wordlist` itself if it is a
 * file path that WORDLIST_PATH accepts; otherwise `undefined`.
 */
function resolveWordlist(wordlist: string): string | undefined {
  if (Object.hasOwn(BUILTIN_WORDLISTS, wordlist)) return BUILTIN_WORDLISTS[wordlist];

  // The normalize comparison refuses `..`, `.` and `//`, so the path stays
  // under the directory it names (symlinks there are root-owned and trusted).
  return WORDLIST_PATH.test(wordlist) && posix.normalize(wordlist) === wordlist ? wordlist : undefined;
}

/** ffuf's arguments for an input whose URL and wordlist were already resolved. */
function buildFfufArgs(input: FfufInput): string[] {
  const {
    url,
    wordlist,
    method,
    extensions,
    filterCodes,
    matchCodes,
    threads,
    headers,
    data
  } = input;

  const args = [
    '-u', url,
    '-w', wordlist,
    '-X', method,
    '-t', threads.toString(),
    '-o', '-',
    '-of', 'json',
    '-s'
  ];

  if (extensions) {
    args.push('-e', extensions);
  }

  if (filterCodes) {
    args.push('-fc', filterCodes);
  }

  if (matchCodes) {
    args.push('-mc', matchCodes);
  }

  if (headers) {
    for (const [key, value] of Object.entries(headers)) {
      args.push('-H', `${key}: ${value}`);
    }
  }

  if (data) {
    args.push('-d', data);
  }

  return args;
}

function parseFfufJsonOutput(output: string): {
  results: FfufResult[];
  requestsSent: number;
} {
  const results: FfufResult[] = [];
  let requestsSent = 0;

  try {
    const jsonStart = output.indexOf('{');
    const jsonEnd = output.lastIndexOf('}');

    if (jsonStart === -1 || jsonEnd === -1) {
      return { results, requestsSent };
    }

    const jsonStr = output.slice(jsonStart, jsonEnd + 1);
    const data = JSON.parse(jsonStr) as {
      results?: Array<{
        url: string;
        status: number;
        length: number;
        words: number;
        lines: number;
        redirectlocation?: string;
      }>;
      stats?: {
        numberOfRequests: number;
      };
    };

    if (data.results) {
      for (const r of data.results) {
        results.push({
          url: r.url,
          status: r.status,
          length: r.length,
          words: r.words,
          lines: r.lines,
          redirectLocation: r.redirectlocation
        });
      }
    }

    if (data.stats) {
      requestsSent = data.stats.numberOfRequests;
    }
  } catch {
    // Failed to parse JSON
  }

  return { results, requestsSent };
}

