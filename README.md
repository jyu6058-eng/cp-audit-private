<!-- CP-AUDIT-USER-GUIDE -->
# CP Fix and CP Audit 1.3

For disposable practice VMs. Take a snapshot and preserve forensic evidence first. Keep this AI-assisted material within your team. The [CP-19 Rules Book, sections 3009–3011](https://www.uscyberpatriot.org/app/uploads/2026/09/CP19_RulesBook_Final-_-2-Sep-2026.pdf#page=31) restricts sharing and forbids AI-generated programs in competition rounds.

## Run it in the guest

Copy the single file [cp-fix.sh](cp-fix.sh) into a trusted directory **inside the VM**. Keep Unix line endings. Run from the directory containing the file. A VMware guest uses the same commands as a standalone virtual machine.

| Guest | Preview | Apply and verify |
|---|---|---|
| Ubuntu, Mint or Debian | `sudo sh cp-fix.sh --preview` | `sudo sh cp-fix.sh` |
| FreeBSD, root console | `sh cp-fix.sh --preview` | `sh cp-fix.sh` |

The preview creates private reports and a copy of the recovery engine. It leaves the security settings unchanged. Running without options requests actual changes. There are no questions about users, administrators or services. A Linux sudo prompt can still appear. On FreeBSD, use an authorized root console or run `su -` first and provide the full path to the file.

The FreeBSD branch uses `/bin/sh` and base tools. No Python, Bash, pip or pkg installation is needed. Linux uses system Python 3.7+ and standard libraries. The separate expanded Linux audit also uses Bash. The fix script runs the main engine twice and never needs to fetch more code.

### Private GitHub download

On an untrusted practice image, keep GitHub credentials outside the guest. Download [the release](https://github.com/jyu6058-eng/cp-audit-private/releases/tag/v1.3) on a trusted host, copy the script into the guest and compare its digest. The commands below assume an already authenticated GitHub CLI with read access in a trusted environment. No token belongs in a URL or command line.

**Linux with authenticated `gh`**

```sh
d=$(mktemp -d) && gh release download v1.3 -R jyu6058-eng/cp-audit-private -p cp-fix.sh -D "$d" && [ "$(sha256sum "$d/cp-fix.sh" | cut -d ' ' -f1)" = "37ae0419bc3290e0353ccf049d6833856b46af0bad662317f8a80c4af452a465" ] && sudo sh "$d/cp-fix.sh"
```

**FreeBSD root with authenticated `gh`**. This download method requires the optional GitHub CLI. The script itself works offline.

```sh
sh -c 'd=$(mktemp -d) && gh release download v1.3 -R jyu6058-eng/cp-audit-private -p cp-fix.sh -D "$d" && [ "$(sha256 -q "$d/cp-fix.sh")" = "37ae0419bc3290e0353ccf049d6833856b46af0bad662317f8a80c4af452a465" ] && sh "$d/cp-fix.sh"'
```

## What CP Fix changes

1. It searches locally and requires one usable README with three separate, clear lists and at least one administrator. Users or services may be explicitly listed as `None`. Conflicting files, multiple candidates with usable lists, missing sections, overlapping admin and user names, and partially understood service lists stop automatic changes. Choose one document with `sudo sh cp-fix.sh --readme /absolute/path/to/README.html`. FreeBSD uses the same options from a root shell. Use `--preview` before `--readme` to inspect the result first.
2. The three lists select a bounded plan. No README command, package name or file path becomes a change instruction. The reader cannot determine whether local scenario text is authentic. Check the source and any free-form exceptions before applying.
3. It tightens permissive modes on selected root-owned system files, account databases and directories. It can add the sticky bit to world-writable `/tmp` and `/var/tmp`. Service names select known root-owned configuration paths, including nginx, Apache, OpenSSH, Samba, MySQL, Postfix and others. Unknown mappings never select an arbitrary file.
4. For listed local users and administrators it checks the actual account record, UID and home path. It can remove group or other write access on eligible home directories. On Linux it can restrict the user's Bash, Zsh, MySQL and PostgreSQL history files. Homes with SSH key concerns are reserved for review. It leaves login keys alone.
5. Linux can apply temporary kernel protections for address randomization, restricted kernel logs, protected links, privileged core dumps and SYN cookies. On FreeBSD it can disable privileged core dumps. It leaves routing, IP forwarding and securelevel to the operator. Kernel changes expire at reboot.
6. It records changes in `/root/.cp-audit`, verifies them and runs the same scope again. The console prints a private `/root/cp-fix.*` directory containing `before.txt`, `before.json`, `after.txt`, `after.json` and a standalone `cp-audit.sh` for recovery. The text report shows remaining findings. No reboot is required to recheck.

**Rollback** uses the exact recovery command printed during apply. Run it as root in the same guest, preferably during the same boot. Alternatively use `sudo sh cp-fix.sh --undo RUN_ID` on Linux or `sh cp-fix.sh --undo RUN_ID` as root on FreeBSD. A changed mode or replaced file is skipped. Exit 3 means there was a conflict, incomplete verification or a partial operation. Check the journal and reports after any interruption. A snapshot is the dependable recovery option if local tools or the guest are compromised.

**Manual decisions** include deleting or locking users, changing passwords or admin membership, installing updates, enabling firewall policy, touching login keys, changing authentication, rewriting configuration contents, removing files, restarting services and altering boot settings. Check required access from a second console. Local checks can miss tampering and a service name alone does not establish that a service works.

## Audit without fixing

The separate [cp-audit.sh](cp-audit.sh) still defaults to read-only. On Linux, `sudo sh cp-audit.sh --all` also runs the expanded playbook. FreeBSD supports either `sh cp-audit.sh --all` or the smaller native-only `sh cp-freebsd.sh --all` as root. These commands can produce partial results without root.

### New checks in 1.3

- Ubuntu is recognized in the main engine. The shared reader handles unclosed HTML heads, decorated headings, box separators, account annotations and password lines. It ignores this guide's examples.
- Linux checks forwarding, nginx version disclosure, web-root environment and backup files, hidden cron entries, login hooks, unpackaged services, suspicious logs, likely history credentials and unusual user attributes. `UNIT_EXEC` records a unit file, line, executable and risk indicators. `sudo sh cp-audit.sh --core-only --evidence` shows selected extra clues only on an interactive Linux terminal. Treat excerpts as sensitive. Filtering can miss unusual secrets.
- The live Linux engine queries locally cached APT upgrade candidates, inspects available nftables and iptables input policies, and checks UFW configuration and kernel chains. It avoids refreshing package metadata and omits local apt.conf overrides. Counts can be stale. A firewall policy alone cannot prove port reachability.
- A live local MySQL or MariaDB server can be checked for anonymous accounts, remote root records and empty password-plugin data. One read-only aggregate query uses local root's existing socket access. It needs a verified client and protected mysql-owned socket. No password guessing, external server, account enumeration output or automatic database edits. Missing prerequisites produce a skip.
- The main Linux report distinguishes high-priority findings, including a world-readable shadow database, disabled UFW configuration, unrestricted passwordless sudo and elevated Bash warnings. A PAM module mismatch alone leaves the expanded pass available. Other flagged tools can still block it. There is no fixed overall 30-minute cutoff. Individual queries have time limits.
- FreeBSD checks MD5 password formats, password and account deadlines, IPv4 and IPv6 forwarding, and configured and live securelevel. It does not print stored hashes.

[Verification notes and limitations](TEST-RESULTS.md)


## What the reader does

1. It searches for local README files in common locations, including user desktops, Documents and home directories, `/root`, the filesystem root and selected application folders. It also examines local document references in README desktop shortcuts. It never launches a shortcut, opens a browser, downloads a page or runs README commands.
2. It reads text, Markdown and HTML lists, including conventional single-column lists and login-first tables. On systems with `pdftotext` installed locally, it also tries PDFs that have selectable text. It skips unsupported files, remote links, scanned images and symlinks. It does not perform OCR.
3. It looks for clearly labeled sections such as **Authorized Administrators**, **Authorized Users** and **Critical Services**. It preserves login case, handles common password labels and annotations, maps familiar names such as OpenSSH and Apache to guest service names, and deduplicates entries.
4. It prints the source and proposed lists. Check `README_SOURCE`, `README_USERS`, `README_ADMINS` and `README_SERVICES` before acting. The report uses `MISSING` and `UNLISTED` to show differences and `SERVICE` for observed service status. These observations never authorize account deletion, password changes or service removal.

For example, a local document like this needs no additional files.

```text
Authorized Administrators:
    ava (you)
Authorized Users:
    sam
    tracy
Critical Services:
    OpenSSH
    Apache Web Server
```

With that scenario, `ava` should be in the admin group. The main audit counts admins as authorized users. A missing `tracy` or an unlisted account appears for review. It checks `ssh` and `apache2` on Linux, or `sshd` and `apache24` on FreeBSD.

## When a list is uncertain

| Finding | Meaning |
|---|---|
| `README_MISSING` or `README_FORMAT` | No usable scenario or unsupported format. General checks continue. |
| `README_SECTION` | A category was absent. An explicitly empty section marked “None” is handled separately. |
| `README_CONFLICT` | Copies disagree. The affected automatic comparison is withheld while the other categories remain available. |
| `README_AMBIGUOUS` | Repeated or unclear account entries. Check the original document. |
| `README_PARTIAL` | Only recognized services were checked. Verify the remaining application or protocol names. |
| `README_OVERRIDE` | A command-line value has priority for that category. |

Free-form instructions, unusual layouts, hidden content, multiple columns, and misleading local files can cause errors. The reader cannot prove a README is genuine or complete. Keep reports private. It recognizes common password annotations, but a value formatted as a bare login can be mistaken for an account. Review the original for forensic questions, exceptions, required software, protected files and service dependencies.

The automatic search is bounded to 32 distinct files, 64 matches and 750 immediate home or application directories. The text limit is 2 MiB. PDFs are limited to 8 MiB before extraction. If necessary, select a single file with `--readme /absolute/guest/path` or disable scenario discovery with `--no-readme`. For a mounted image, paths supplied to `--readme` start at that image’s root. Existing `-u`, `-a` and `-c` options override only the corresponding detected list. These switches apply to the main audit.

```sh
sh cp-audit.sh --readme "/home/ava/Desktop/Read Me.html" --all
sh cp-audit.sh --root /mnt/lab --readme /home/ava/Desktop/README.txt --all
```

Use `--core-only` on Linux to skip the expanded Bash audit. The `-f` option skips some integrity and file checks. Reserve it for initial triage. The expanded Bash entry point is available separately with `--playbook` as the first option.

## Understanding the main audit

| Label | Next step |
|---|---|
| HIGH | Inspect first. A heuristic can flag something legitimate. Preserve the evidence. |
| FIX | Check the exact old and proposed octal permissions. CP Audit requires an explicit apply option. CP Fix applies its narrower plan by default. |
| REVIEW | Check against the scenario. An installed tool, service, shared key or write permission may be intentional. |
| SKIP | The audit could not verify this item. Check privileges and available tools. |
| INFO | Use this inventory to verify users, services and ports. |

Manual overrides are optional. To replace both discovered account lists, supply `users.txt` with ordinary users and `admins.txt` with administrators. Use one case-sensitive login per line. Keep passwords out. Supply both files together. Users in the admin list count as authorized. Supply group membership and critical services with the exact names in the README.

```sh
sh cp-freebsd.sh -u users.txt -a admins.txt -g editors=ann,lee -c sshd,nginx --all
sudo sh cp-audit.sh -u users.txt -a admins.txt -g editors=ann,lee -c ssh,apache2 --all
```

Replace the examples with the actual requirements. Repeat `-g` for multiple groups. The main checks use local account files, the usual UID range 1000–65533, and sudo on Linux or wheel on FreeBSD. Both primary and supplemental groups count. Check external directories, special service accounts, sudoers and doas separately. An rc flag and a process name do not establish application health.

For the original detailed Bash format on a live Linux practice VM, use this optional command. The standalone Bash mode can discover lists automatically and is also available if the main Linux interpreter is missing. The original playbook convention for `-u` is a list of **all** allowed users, including admins. Pass `--playbook` first. It accepts `-a`, `-u`, `-c`, `-o`, `-n`, `-f` and `-h`. It always saves a new report. Its default is `./cp-audit-report.txt`.

```sh
sudo sh cp-audit.sh --playbook -n -o /root/playbook.txt
```

## Separate advanced controls for CP Audit

These opt-in controls select a broader permission plan including startup files. They do not have the README gate built into CP Fix.

Inspect the report and each writable startup file before changing permissions. A corrected mode can make a previously ignored job eligible to run. Test from a snapshot. In a root console with the script in the current directory, choose **one** command after reviewing the plan. Substitute `cp-audit.sh` for the universal file.

```sh
sh cp-freebsd.sh --apply
sh cp-freebsd.sh --apply --kernel
```

* `--apply` computes a fresh plan and tightens selected root-owned account databases, private host keys, startup files, service configurations and directories. It can add the sticky bit to a world-writable `/tmp` or `/var/tmp`. It does not edit user lists, reset passwords, remove software, delete files, change firewall rules or restart services. Those decisions require the scenario.
* `--kernel` additionally sets the listed runtime values until reboot. Review these carefully on routers and service hosts. No sysctl configuration files are rewritten.
* Changes are checked and recorded under `/root/.cp-audit`. Save the printed run ID. FreeBSD checks file identity, timestamp, owner, mode, hard links, parent permissions and access lists. It accepts ordinary POSIX and standard three-entry FreeBSD ZFS access lists. Unusual ACLs require review. It records verified changes separately and skips changed files on undo.
* A run can partially succeed. Exit 0 means the operation completed, even if the report contains findings. Exit 2 indicates a usage or operation error. Exit 3 indicates a partial change or conflict. Check all messages. A journal does not replace a snapshot. Undo can restore insecure modes and cannot recover changed contents. After an interruption inspect the journal, lock and last attempted change before proceeding.

Use the same guest and version for rollback, preferably in the same boot. Replace `RUN_ID` with the printed value. FreeBSD versions 1.1 through 1.3 use native TSV journals. Retain the prior script if you need to undo a 1.0 FreeBSD run.

```sh
sh cp-freebsd.sh --undo RUN_ID
sh cp-freebsd.sh --all --compare /root/before.json --json /root/after.json
```

`--json` and `-o` capture the audit before any changes in the same invocation. Repeat the same version, options, lists and service profile for comparison. If the README changes the detected lists, capture a new baseline. Keep native JSON as generated. `CONFIG` lines identify changed fingerprints. A missing observation can also reflect a skipped check. Verify required services from a client and log in from a second console before ending the original session.

## Offline inspection

Use a trusted rescue guest and a static read-only filesystem mount, including home and any required separate datasets. Put reports and scripts outside that tree. These commands accept mounted directories. Extract or mount VM disks separately.

```sh
sh cp-freebsd.sh --root /mnt/lab --all --json /root/bsd-disk.json
sudo sh cp-audit.sh --root /mnt/lab --all --json /root/linux-disk.json
```

The native FreeBSD edition requires a FreeBSD tree. Offline audits refuse changes and avoid running image programs. They cannot inspect live sockets, services, effective SSH settings or the running kernel. Scans have depth, file type, size and sample limits. Static checks do not resolve every include, expansion or precedence rule. Local package databases and utilities may themselves be altered. Validate important findings against independent trusted sources.

## How to investigate the extra checks

| Finding | What it adds without a README |
|---|---|
| SETUID_SHELL | Compares a root setuid file to available shells by SHA-256, even if renamed. Verify provenance and preserve a copy before containment. |
| SHARED_STARTUP | Groups references from distinct startup files to the same executable. Check every trigger to understand why a change comes back. |
| STARTUP_TRUST | Examines ownership and write access along a referenced path. A replaceable directory can undermine a protected file. |
| REUSED_LOGIN_KEY | Detects shared public key material across local accounts even with different key comments. Confirm intended key ownership. |
| PROCESS_IMAGE | Flags Linux processes still using deleted, memory-backed or temporary executables. Check legitimate upgrades before drawing conclusions. |
| CONFIG in comparisons | Finds configuration changes between two runs even when individual settings look ordinary. No raw file bodies in reports. |
| DISGUISED_FILE | Compares selected image and text extensions to archive, document and executable signatures. |
| SYSCTL_CONFLICT | Highlights contradictory persistent settings. Compare with live values and locate the effective override. |
| HOME_WORLD_WRITE | Groups exposed files by home directory so a large tree cannot bury other findings. The count includes the first example. |
| BSD_TOOR | Separates a locked conventional FreeBSD alias from an unexplained duplicate UID 0 account. Verify alternate login paths. |

## Reproduce the checks

To reproduce the 18 scenario checks use `sh test_scenario.sh ./cp-audit.sh` from Linux or FreeBSD. On FreeBSD you can also use `sh test_scenario.sh ./cp-freebsd.sh`.

On FreeBSD, run either additional test command in the unpacked folder. Both use base tools and temporary offline examples. They never invoke live remediation.

```sh
sh test_freebsd.sh ./cp-freebsd.sh
sh test_freebsd.sh ./cp-audit.sh
```

For the portable Linux engine, run `python3 -IB test_audit.py`. Administrator rights are unnecessary for these fixture tests. The separate live apply and undo tests are described in `TEST-RESULTS.md`.

## File integrity

The ZIP includes `SHA256SUMS`. Compare a copied file with its recorded SHA-256 using `sha256 -q cp-freebsd.sh` on FreeBSD or `sha256sum cp-audit.sh` on Linux. Keep the trusted copy of the checksums separate from the guest.
