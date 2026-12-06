import { posix } from 'node:path';

// Programs read every line of a wordlist, and some send each line to the
// target and echo it in the results (ffuf), so a wordlist from anywhere else
// (~/.aws/credentials, /mnt/c/...) could hand a local file to the target and
// to the caller. Hence one file, under the standard wordlist directories of
// the WSL distro, in plain characters: ffuf splits `-w` on commas and reads
// `path:KEYWORD`, so neither `,` nor `:` may pass.
const WORDLIST_PATH = /^\/usr\/share\/(?:seclists|wordlists)\/[A-Za-z0-9._+/-]*[A-Za-z0-9._+-]$/;

/** Where wordlists may come from, for error messages and schema descriptions. */
export const WORDLIST_DIRECTORIES = '/usr/share/seclists/ or /usr/share/wordlists/';

/** Whether `path` is one normalized file path under WORDLIST_DIRECTORIES. */
export function isWordlistPath(path: string): boolean {
  return WORDLIST_PATH.test(path) && posix.normalize(path) === path;
}
