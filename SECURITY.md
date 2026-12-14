# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 2.x.x   | :white_check_mark: |
| < 2.0   | :x:                |

## Reporting a Vulnerability

If you discover a security vulnerability in mcp-vanguard, please report it responsibly:

1. **Do NOT** open a public GitHub issue
2. Report it privately through GitHub's private vulnerability reporting: [open a new security advisory](https://github.com/skyvanguard/mcp-vanguard/security/advisories/new) ([how it works](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing/privately-reporting-a-security-vulnerability))

### What to Include

- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

### Response Timeline

- Initial response: 48 hours
- Status update: 7 days
- Fix timeline: Depends on severity

## Security Considerations

### This Tool's Purpose

mcp-vanguard is designed for **authorized security testing only**. Users are responsible for:

- Obtaining proper authorization before testing
- Staying within defined scope
- Following applicable laws and regulations

### Built-in Protections

- **Scope Management**: Tools check targets against the defined scope; active (DANGEROUS) tools that take a target refuse to run until a scope is set
- **Permission Tiers**: Unknown tools are blocked; DANGEROUS tools need a scope, SAFE (passive) tools do not
- **Rate Limiting**: Built-in controls to prevent abuse
- **No Shell**: Programs start directly (`shell: false` on Windows, `wsl --exec` in WSL), so each argument reaches the program as one literal value and is never read by cmd.exe or bash
- **Executable Lookup**: On Windows, programs (including `wsl.exe`) start by their absolute path from the directories of `PATH`, never from the working directory
- **Working Directory**: Every program starts in a new empty directory, removed after the run, never in the server's own working directory
- **Command Allowlists**: Only permitted commands can execute via executors
- **Target Validation**: Scan targets must be a hostname, an IP address or a CIDR range; anything else is refused before a command line is built
- **File Inputs**: ffuf wordlists come only from `/usr/share/seclists/` or `/usr/share/wordlists/`, and nuclei templates only as relative paths, which resolve to the nuclei templates directory
- **Audit Logging**: All tool calls and security events are logged
- **Safe Error Handling**: Sensitive data is masked in error messages

### Security Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        MCP Server                                │
├─────────────────────────────────────────────────────────────────┤
│  Target Validation    │  Permission Check   │  Scope Validation │
│  (target.ts)          │  (server.ts)        │  (scope-match.ts) │
├─────────────────────────────────────────────────────────────────┤
│                     Audit Logging (audit.ts)                     │
├─────────────────────────────────────────────────────────────────┤
│  Command Allowlist    │  No Shell (argv)    │  Safe Error       │
│  (executor/*.ts)      │  (executor/*.ts)    │  (safe-error.ts)  │
└─────────────────────────────────────────────────────────────────┘
```

### Command Allowlists

**Windows Executor** (`executeWindows`):
- nmap, ffuf, nuclei, ping, tracert, nslookup, ipconfig, netstat, curl

**WSL Executor** (`executeWSL`):
- nmap, ffuf, nuclei, whois, dig, host, curl, wget, ping, traceroute, which, echo
- john, cewl, searchsploit, ssh-audit, smbclient, ldapsearch, snmpwalk, arp-scan, helm, cat

No shells, and not enum4linux: the classic Perl enum4linux builds shell command lines from values the target reports. Each argument reaches the program as one argv entry. Values that could be read as an option, or that a program hands to a shell (searchsploit runs its search terms through `eval`), are checked by the tool: targets, ports, paths, search terms, OIDs, base DNs and names. A test fails if a tool declares or calls a program that is not on the allowlist, and only `vanguard_helm_audit` may run `cat`.

Known limits of these tools:
- `vanguard_smb_enum` gives smbclient the password in the `PASSWD` environment variable, not on its command line. While smbclient runs, processes of the same user, in the WSL distro and on Windows, can still read it from the environment of smbclient and of `wsl.exe`.
- `vanguard_helm_audit` reads any `.yaml` or `.yml` file the WSL user can read. It returns only which security patterns matched, not the content, and a repo/chart reference downloads the chart from a repository configured in helm.
- `vanguard_ldap_enum` binds anonymously, and LDAPS needs a server certificate the distro trusts.

Any command not in the allowlist will be blocked and logged as a security event.

### Safe Usage Guidelines

1. Always set scope before testing (active tools refuse to run without one):
   ```
   vanguard_set_scope with targets: ["authorized-target.com"]
   ```

2. Use passive tools first (SAFE tier)
3. Only use active tools (DANGEROUS tier) with authorization
4. Never use against production systems without permission

## Legal Disclaimer

Unauthorized access to computer systems is illegal. This tool is provided for educational and authorized testing purposes only. The authors are not responsible for misuse.
