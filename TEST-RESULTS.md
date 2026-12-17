# CP Fix and CP Audit 1.3 verification

Tested on December 17, 2026, in disposable QEMU guests without network adapters. The launcher ran inside each guest. The guests used temporary filesystems and synthetic scenario data. The commands in the guide are intended for an authorized console in an isolated practice VM.

## Results

| Environment | Coverage | Result |
|---|---|---|
| Minimal Debian 12 userspace and Linux kernel, Python 3.11 | 31 engine tests, 18 scenario tests, live CP Fix and expanded audit | Passed |
| FreeBSD 15.1-RELEASE amd64 | 19 native tests, 18 scenario tests through each of the universal and standalone scripts, live CP Fix | Passed with no Python present |
| Ubuntu 24.04 metadata on the Debian guest | Full Linux audit with a planted checksum mismatch on an inert file named `pam_deny.so` | Recognized Ubuntu and completed the expanded playbook while reporting the mismatch |
| Mint 21, Ubuntu 24.04 and Debian 10 metadata fixtures | Main OS detection and offline checks | Passed |
| Windows host, standard library | 31 engine fixture tests plus Python 3.7 grammar parse | Passed |

### Live changes in disposable guests

| Fixture | Original mode | Applied mode | After ordinary undo |
|---|---|---|---|
| Linux `/etc/shadow` with root group | 0644 | 0600 | 0644 |
| Linux listed admin home without SSH server or keys | 0777 | 0755 | 0777 |
| Linux `/etc/nginx/nginx.conf` with nginx listed | 0666 | 0644 | 0666 |
| FreeBSD `/usr/local/etc/nginx/nginx.conf` with nginx listed | 0666 | 0644 | 0666 |
| FreeBSD `/tmp` | 0777 | 1777 | 0777 |

Both guests checked these conditions.

- No scenario document resulted in exit 2 and unchanged fixture modes.
- An automatically discovered document supplied the users, administrators and critical services. Preview preserved the original modes.
- The first apply verified mode changes. Content checksums stayed the same. The second run required no further changes to the fixtures. A normal undo restored the original modes.
- Two contradictory documents stopped automatic changes. Selecting a single file with `--readme` worked.
- After another apply, a separate manual change put the nginx config at 0600. Undo kept 0600, restored the other modes and reported the conflict with exit 3.

Linux also checked that the repeat run produced zero new HIGH or FIX findings on its clean fixture. The live tests exercised permission repair. They did not force a change to every optional kernel setting.

### What the tests establish

The included synthetic scenarios cover malformed HTML with an open head, titles and scripts, parenthetical heading notes, UTF-8 separators, trailing account annotations, password labels, separate password lines, local desktop shortcuts, symlinks, empty sections and conflicts. An extra guard prevents this package's usage guide from becoming scenario policy.

Engine tests include unlisted ordinary and hidden names, web backups, secret redaction, unusual logs, service command evidence, SSH-related home protection, and filtering by the README. APT, database and firewall responses were simulated for the relevant unit tests. The guest tests did not connect to a production database or validate a full live firewall deployment.

Reproduce the offline tests with the commands in [README.md](README.md#reproduce-the-checks). The tests create temporary fixture directories. They do not alter the running host's system files. Live tests require disposable VM copies and are separate from the shipped offline suite.

### Limits

No original BotForge disk or collection of six original README files was available for this run. The reader changes were adapted from the supplied review patch and tested against representative layouts. The older review's scores have not been reproduced or improved by a measured amount here. No scoring engine, competition image or scoring data was used. VMware, full Mint and Ubuntu installations and a real Python 3.7 runtime were not exercised in these tests. Installed tools, inaccessible paths, local tampering and scenario-specific exceptions affect coverage.

Keep the material private and outside competition rounds. See the [CP-19 Rules Book, sections 3009–3011](https://www.uscyberpatriot.org/app/uploads/2026/09/CP19_RulesBook_Final-_-2-Sep-2026.pdf#page=31).
