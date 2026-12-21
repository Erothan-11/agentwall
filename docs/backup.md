# backup

`agentwall backup` checks backups. It answers three questions:

- Is this backup what I think it is? Files are hashed into a signed manifest, and later backups are compared with it.
- Did an intruder leave something inside it? It looks for webshells, new administrators, and scheduled tasks that will come back with a restore.
- Could the same intruder destroy the backups? It checks whether the destination is writable from here, whether files are immutable or append-only, and how old the newest copy is.

An attacker who gets a shell on a web server, a human or an agent driving one, usually does three things. They add a way back in: an admin account, a must-use plugin, a cron line, an SSH key. They hide it from the dashboard. Later they may delete or encrypt the data. Backups catch all three, but only if somebody looks inside them before restoring. The usual case is a restore that brings the backdoor back with it.

It only reads. Nothing is extracted, restored, modified or deleted. Python's standard library is enough: there are no cloud SDKs and no network calls, except optional alerts.

## Commands

```
agentwall backup baseline     [LABEL=]SOURCE... -m MANIFEST     # hash a known-good set, sign the manifest
agentwall backup verify       [LABEL=]SOURCE... -m MANIFEST     # compare a later set with it
agentwall backup inspect      [LABEL=]SOURCE...                 # content checks only, no manifest
agentwall backup check-target DIRECTORY                         # destination and retention
agentwall backup show         MANIFEST                          # summary and signature of a manifest
```

A source is one of these:
- a directory;
- a tar archive, plain or compressed with gzip, xz or bzip2;
- a zip archive;
- a SQL dump, plain or compressed with gzip, xz or bzip2;
- `-` with `--format tar` or `--format sql`, to read stdin (`zstd -dc site.tar.zst | agentwall backup verify --format tar site=- ...`).

The label names a source in the manifest. By default it is the file name without its date (`site-2026-12-21.tar.gz` becomes `site.tar.gz`), so each night's archive is matched with the same entry in the manifest.

Common options:
- `--json` gives a JSON report;
- `--events FILE` appends `backup-*` events;
- `--fail-on LEVEL` sets the exit code (`critical`, `high`, `medium`, `low` or `none`; default `high`);
- `--show-identities` prints administrator logins and emails in the terminal report;
- `--top N` sets how many findings are shown;
- `--all` also shows info findings;
- `-c backup.ini` names the configuration (default `$AGENTWALL_BACKUP_CONFIG`, then `/etc/agentwall/backup.ini` if it exists; every key has a default, see [examples/backup.ini](../examples/backup.ini)).

## What it checks

### Files

Every regular file is hashed with SHA-256 as it streams past. The manifest keeps type, size, mode, modification time, hash and link target per path. `verify` lists what was added, changed and removed, then applies the path rules of [signatures/backup.ini](../signatures/backup.ini):

| Rule | Severity | When |
|---|---|---|
| `script-in-uploads` | high | a `.php`, `.phtml`, `.phar`, `.sh`, `.py`, ... file added or changed in an upload directory (`wp-content/uploads/`, Drupal `sites/*/files/`, Magento `pub/media/`, `images/`, `uploads/` ...) |
| `core-modified` | high | WordPress `wp-admin/`, `wp-includes/` and root files, Drupal `core/`, Joomla `libraries/src/`, Magento framework, Nextcloud `lib/private/` added, changed or removed |
| `server-config` | high | `.htaccess`, `.user.ini`, `php.ini`, `web.config`, `.htpasswd` added or changed |
| `app-config` | medium | `wp-config.php`, `configuration.php`, `settings.php`, `env.php`, `config.php` changed |
| `mu-plugin-added` / `mu-plugin-changed` | high / medium | `wp-content/mu-plugins/` |
| `wp-drop-in` | high | `db.php`, `object-cache.php`, `advanced-cache.php`, `sunrise.php` ... in `wp-content/` |
| `scheduled-task-file` | high | `/etc/crontab`, `/etc/cron.*/`, `/var/spool/cron/`, at spool, systemd timers |
| `ssh-keys` | high | any `authorized_keys` added or changed |
| `account-files` | high | `/etc/passwd`, `shadow`, `group`, `sudoers`, `sudoers.d/` |
| `startup-files` | medium | `rc.local`, `profile.d/`, `init.d/`, systemd services, shell rc files |
| `ld-preload` | critical | `/etc/ld.so.preload` |
| `plugin-added` | low | plugin or theme PHP added |

Rules match at any depth (`wp-content/uploads/**` also matches `var/www/site/wp-content/uploads/...`), so the same file works for archives of `/`, of `/var/www` or of the site alone. Change, add or remove `[rule:NAME]` sections to fit your sites.

Built into the comparison:
- an executable added or changed (ELF, PE or Mach-O magic): high;
- a file that gained the setuid or setgid bit: high;
- a file in a web directory that became executable: medium;
- a symbolic link added that points outside the backup: medium;
- more than 30% of the files gone (at least 50): `mass-removal`, high;
- an archive less than half the size of the manifest's copy: high;
- a database table gone (medium), or one that lost more than half its data (from 64 KiB up; medium);
- a dump or a source of the manifest missing from the set: high.

### Content

File content is searched for the patterns of `[content-php]`, `[content-config]` and `[content-image]`. Only the first 2 MiB of each file is read, and only PHP-like files (by extension, or any file whose head holds `<?php`), server configuration files and images:

- **PHP:** `eval(base64_decode(...))` and the like, `system($_GET[...])` and other executions of request data, variable functions called with request data, `preg_replace` with `/e`, `include` of an image or a remote URL, long base64 blobs, hex and `chr()` chains, names of known shells.
- **Configuration:** `auto_prepend_file`, PHP handlers for image extensions, redirects to other sites.
- **Images:** PHP code inside an image (polyglot files).

A pattern found in a file that is unchanged since the manifest is reported once at `low` as `pattern-accepted`. Security plugins carry webshell names in their signature files, for example. A baseline accepts them, so `verify` only raises what is new.

### Administrators inside SQL dumps

Dumps are read as text, one statement at a time; nothing is restored or run. Rows are decoded only for the tables below, and only for the columns needed. Password hashes, sessions and tokens are never decoded or kept. Every other `INSERT` is skipped with a quote-aware scan, so a post containing the text `INSERT INTO wp_users ...` cannot add or hide a row.

| Platform | Administrators |
|---|---|
| WordPress | `{prefix}usermeta` `{prefix}[N_]capabilities` holding `administrator` (any prefix, every blog of a network), joined with `{prefix}users`; super admins in `{prefix}sitemeta` `site_admins` |
| Drupal | uid 1, and users with a role in `drupal_roles` (`user__roles` in 8 and later, `users_roles` with `role` in 7) |
| Joomla | `{prefix}user_usergroup_map` group in `joomla_groups` (8, Super Users) |
| Magento | every `admin_user` row |
| PrestaShop | every `{prefix}employee` row (profile 1 is SuperAdmin) |
| Moodle | `{prefix}config` `siteadmins` with `{prefix}user` |
| Nextcloud | `{prefix}group_user` in `nextcloud_groups` (admin), email from `{prefix}preferences` |

The table names are regular expressions in `[tables]`. The columns each kind needs are fixed in `agentwall/backup/admins.py`, so a table that only shares a name is ignored. mysqldump and MariaDB dumps are read with extended inserts, column lists and `_binary` values. pg_dump plain format is read with `COPY ... FROM stdin`, `--inserts` and `E''` strings. pg_dump custom and directory formats need `pg_restore -f dump.sql` first.

An administrator is flagged:
- **high** when it is new since the manifest. With `[admins] expected` set, it is high when it is not on that list instead.
- **high** when the email domain is not in `allowed_domains`.
- **medium** when the account was created less than `recent_days` (30) before the dump. The date is taken from the dump footer, or from the file's time.
- **medium** when a capability row points to a user that does not exist.
- **low** (`admin-removed`) when an administrator of the manifest is gone.

### Scheduled tasks

The WordPress `cron` option is read with a PHP serialize parser written for this tool, not with `unserialize`. Objects are never built: a serialized object in the arguments of an event is itself a finding. A hook is checked in this order:
- **known:** a hook of WordPress core or WooCommerce (`[wp-cron] known` and `prefixes`), or one of `[schedules] known_hooks`. Known hooks raise nothing.
- **unknown:** `low`, or `medium` when it is new since the manifest.
- **suspicious:** `high` for a suspicious name (`[wp-cron] suspicious_hooks`), arguments holding PHP, `base64_decode` or request variables, arguments matching the command patterns below, or a serialized object.

Inside file backups, these are parsed into tasks:
- `/etc/crontab`, `/etc/cron.d/`, `/etc/anacrontab`;
- user crontabs in `/var/spool/cron/`;
- scripts in `/etc/cron.{hourly,daily,weekly,monthly}/`;
- systemd timers and services (`/etc/systemd/system`, `~/.config/systemd/user`);
- at jobs.

Commands are checked against `[content-cron]`:
- `curl | sh`, `base64 -d | sh`, reverse shells, miners: critical;
- inline interpreters (`python -c`), binaries in `/tmp` or `/dev/shm`: high;
- downloads and hidden directories: medium.

Each task gets a stable id, so `verify` reports new tasks (high, medium for services). A crontab or service of the web server user (`web_users`) is high, and a waiting at job is medium. Passwords and tokens in commands (`-pSECRET`, `password=`, `Authorization:`, `user:pass@`) are masked before anything is stored or printed.

## Manifests and the key

The manifest is JSON (gzip when its name ends in `.gz`), written atomically with mode 600. It holds:
- per source: the entries, the content pattern names per file, executables, the archive's own size and SHA-256;
- per dump: the tables with row and byte counts;
- the administrators as HMACs;
- the system tasks, with masked commands;
- the WordPress cron hooks, with their arguments hashed.

It is signed with `HMAC-SHA256(key, "agentwall-backup-manifest\0" + canonical JSON)`. The key is 32 random bytes in `[backup] secret_file` (default `~/.local/share/agentwall/backup.secret`), created by the first `baseline`.

`verify` reports a manifest whose signature does not match as `manifest-invalid` (critical), and an unsigned one as `manifest-unsigned` (medium). A manifest made with another key, or a missing key file, is an error (exit 2), never a silent pass. `show` prints the signature state.

The point of the key is that the place where the backups live never holds it:

- Run `verify` where the backups are pulled to, or on a separate monitoring host that reads them, with the key and the manifests there.
- The server being backed up, the backup job's credentials and the backup storage must not be able to read the key. If they can, an intruder who rewrites the backups can rewrite the manifest too.
- Keep a copy of the key and of the known-good manifest offline. They are small.

## Privacy

Administrator logins and emails are personal data. They are handled as in [guard](guard.md#privacy):
- they are only ever stored or sent as `HMAC-SHA256(key, purpose + "\0" + normalised value)`, cut to 24 hex characters, with the purposes `account`, `mailbox` and `domain`;
- the manifest, the JSON report, the events and the alerts carry only these values;
- the terminal report shows the clear login and email only with `--show-identities`, and only on the terminal;
- password hashes are never read.

`inspect` without a key file uses a one-off key: its pseudonyms are not stable from one run to the next. The tests check every output for the clear values, the password hash placeholders and the secrets of the fixtures.

## Wiring it into a nightly backup job

Make the known-good baseline once, after a review: a clean install, the day after an audit, or after each planned update.

```console
$ agentwall backup baseline -c /etc/agentwall/backup.ini -m /var/lib/agentwall/backup/known-good.json.gz \
      site=/srv/backups/site-2026-12-20.tar.gz db=/srv/backups/db-2026-12-20.sql.gz
```

Check every new backup against two manifests:
- **the known-good one:** core files, configuration and SSH keys, where every difference matters;
- **yesterday's:** new administrators, new tasks and wiping, where only the last day's changes matter.

`--save` writes the manifest of tonight's set for tomorrow's run.

```sh
#!/bin/sh
# /etc/cron.daily/agentwall-backup, after the backup job; runs where the backups are pulled to.
set -u
day=$(date -u +%F)
dir=/srv/backups
state=/var/lib/agentwall/backup
set -- site="$dir/site-$day.tar.gz" db="$dir/db-$day.sql.gz"
agentwall backup verify -c /etc/agentwall/backup.ini -m "$state/known-good.json.gz" --fail-on critical "$@"
agentwall backup verify -c /etc/agentwall/backup.ini -m "$state/previous.json.gz" \
    --save "$state/previous.json.gz.new" "$@" && mv "$state/previous.json.gz.new" "$state/previous.json.gz"
agentwall backup check-target -c /etc/agentwall/backup.ini "$dir"
```

`previous.json.gz` only moves forward when the night was clean (exit 0). Otherwise the next run still compares with the last good night, and the finding stays visible. With `[backup] events` set, every finding is a JSON line in the shared event format. With `[alerts]` set (ntfy, webhook or mail, the respond notifier), findings at the `on` levels are sent as one message per run. A systemd timer works the same way; give the unit `ProtectSystem=strict` and read-only access to the backup directory.

After a planned update (WordPress core, plugins), expect `core-modified` and `plugin-added`. Look at them, then make a new known-good baseline.

## The backup destination: `check-target`

`check-target` reads the destination and never writes to it, not even a test file:

- **Writability.** It checks with `os.access` whether the current user can change the directory, or rewrite each backup file. Run it as the backup job's user. If that user can delete the backups, so can anyone who takes over the job.
- **Attributes.** On Linux with e2fsprogs, `lsattr -d` reports the immutable (`i`) and append-only (`a`) attributes. A directory or files carrying either are not reported as writable.
- **Mount.** From `/proc/self/mounts`, it shows whether the target is mounted read-only, and whether it is on zfs or btrfs, where snapshots are available.
- **Retention**, per series, where a series is a backup name without its date:
  - the newest copy older than `max_age` (26h): `stale`, high;
  - gaps longer than `gap_factor` (2) times the usual interval: medium;
  - the newest copy smaller than `drop_ratio` (0.5) times the median of the last `history` (7) copies: `size-drop`, high. That is a sign of data wiped or encrypted before the backup ran, or of a broken job;
  - empty backup files: high.

  Dates come from the file names (`2026-12-21`, `20261221T0300`), or else from the modification time.

Setups that keep a copy out of reach of the machine being backed up. agentwall checks the local signs of some of them, but does not set any of them up or talk to them:

| Setup | How | What protects the copy |
|---|---|---|
| restic or borg append-only | `borg serve --append-only` in `authorized_keys` on the repository host; restic `rest-server --append-only` | the client can add snapshots but not delete or rewrite them; prune runs on the repository host with its own credentials |
| S3 Object Lock | a bucket with Object Lock in compliance mode and a default retention; the backup credentials have no `s3:BypassGovernanceRetention` or lifecycle rights | objects cannot be deleted or overwritten until the retention ends, even with the account's keys |
| Pull-only host | the backup host connects to the server (`rsync -a --link-dest` over SSH with a forced command such as `rrsync -ro`), the server has no credentials for the backup host | nothing on the server can reach the copies |
| ZFS or btrfs snapshots | read-only snapshots on the backup host after each run (`zfs snapshot`, `btrfs subvolume snapshot -r`), pruned by the host itself | a later deletion of the live copy leaves the snapshots |
| Offline copy | a disk or tape rotated out, or a host that is powered off between runs | nothing online at all |
| `chattr +a` / `chattr +i` | append-only directory, immutable files after the write, on the backup host (root only) | the job's user cannot delete or modify; root still can |

Whatever the setup, test a restore regularly: restore it to a scratch host and run `agentwall backup inspect` on what came back.

## Sample files

[examples/backup/](../examples/backup/) holds a fake WordPress site with a system crontab and an SSH key, its MySQL dump, and a compromised copy of both, all made up. `python3 tests/backup_fixtures.py` rebuilds them. `sample.secret` is a sample key; never use it for real backups.

```console
$ agentwall backup baseline --key-file examples/backup/sample.secret -m /tmp/known-good.json \
      examples/backup/site-2026-12-20.tar.gz examples/backup/db-2026-12-20.sql.gz
...
Findings (2)
  severity  type      kind              source       path                                                    message
  CRITICAL  content   webshell-pattern  site.tar.gz  var/www/site/wp-content/plugins/scanner/signatures.php  content matches known-shell
  LOW       schedule  wp-cron           db.sql.gz                                                            WordPress cron shop_helper_sync on db.sql.gz/wp_ (hourly): unknown hook

$ agentwall backup verify --key-file examples/backup/sample.secret -m /tmp/known-good.json \
      examples/backup/site-2026-12-21.tar.gz examples/backup/db-2026-12-21.sql.gz
  manifest /tmp/known-good.json: created 2026-12-21, signature valid
  changes in site.tar.gz: 8 added, 3 changed, 61 removed, 0 mode changes (36 files, manifest 89)
  changes in db.sql.gz: 0 added, 1 changed, 0 removed, 0 mode changes (1 files, manifest 1)

Findings (18)
  severity  type      kind                 source       path                                               message
  CRITICAL  content   webshell-pattern     site.tar.gz  var/www/site/.htaccess                             content matches php-handler-images
  CRITICAL  content   webshell-pattern     site.tar.gz  var/www/site/wp-content/mu-plugins/loader.php      content matches error-silence-exec, exec-request
  CRITICAL  schedule  wp-cron              db.sql.gz                                                       WordPress cron wp_maintenance_check on db.sql.gz/wp_ (single): arguments match pipe-to-shell, download; unknown hook, new since the manifest
  CRITICAL  schedule  cron                 site.tar.gz  var/spool/cron/crontabs/www-data                   cron */5 * * * *: command matches pipe-to-shell, download, url; runs as the web server user www-data; new since the manifest
  HIGH      admin     admin                db.sql.gz                                                       account dbe13e88581e: wordpress db.sql.gz/wp_ (administrator): new since the manifest; account created 2 day(s) before the dump
  HIGH      changed   core-modified        site.tar.gz  var/www/site/wp-includes/load.php                  core file of the application added, changed or removed (expected after an update: make a new baseline) (changed)
  HIGH      changed   executable-added     site.tar.gz  var/www/site/wp-content/uploads/2026/12/kworker    ELF executable added or changed
  HIGH      changed   mass-removal         site.tar.gz  (+59 more)                                         60 of 72 files of the manifest are gone (wiping, or a broken backup job)
  HIGH      changed   mu-plugin-added      site.tar.gz  var/www/site/wp-content/mu-plugins/loader.php      must-use plugin added (loaded on every request, not listed in the plugin screen) (added)
  HIGH      changed   scheduled-task-file  site.tar.gz  var/spool/cron/crontabs/www-data                   scheduled task file added or changed (added)
  HIGH      changed   server-config        site.tar.gz  var/www/site/.htaccess                             web server or PHP configuration file added or changed (changed)
  HIGH      changed   ssh-keys             site.tar.gz  root/.ssh/authorized_keys                          SSH authorized_keys added or changed (changed)
  HIGH      content   webshell-pattern     site.tar.gz  var/www/site/wp-content/uploads/2026/12/logo.png   content matches php-in-image
  HIGH      content   webshell-pattern     site.tar.gz  var/www/site/wp-includes/load.php                  content matches include-image
  MEDIUM    changed   table-shrunk         db.sql.gz    db.sql.gz                                          1 table(s) lost more than 50% of their data
  MEDIUM    changed   became-executable    site.tar.gz  var/www/site/wp-content/uploads/2026/12/kworker    file in a web directory made executable
  LOW       content   pattern-accepted     site.tar.gz  var/www/site/wp-content/plugins/scanner/signatures.php  content pattern known-shell, unchanged since the manifest (accepted there)
  LOW       schedule  wp-cron              db.sql.gz                                                       WordPress cron shop_helper_sync on db.sql.gz/wp_ (hourly): unknown hook
...
Administrators (2)
  platform   site           role           who                   created     active  flag
  wordpress  db.sql.gz/wp_  administrator  account dbe13e88581e  2026-12-19  yes     high
  wordpress  db.sql.gz/wp_  administrator  account 93d17edb2456  2024-03-01  yes
  (pseudonyms; --show-identities prints logins and emails on this terminal only)
```

The test suite also feeds a copy with an `eval(base64_decode($_POST[...]))` file in the uploads directory, from memory and through stdin. That sample is not in `examples/`, because antivirus scanners strip it out of archives on disk.

## Events

With `--events FILE` (or `[backup] events`), every finding of `low` or above is appended in the shared event format, with source `backup` and no client. The types are:

| type | what |
|---|---|
| `backup-changed` | a path rule, an executable, a set-id bit, a link, a mass removal, a size drop, a missing source, dump or table |
| `backup-content` | a content pattern, an archive problem (unsafe name, duplicate entry, bomb, corrupt member, oversized file) |
| `backup-admin` | an administrator flagged or removed |
| `backup-schedule` | a system task or WordPress cron event flagged or removed |
| `backup-manifest` | a manifest that is unsigned, tampered with or unchecked |
| `backup-stale` | retention: stale, gap, size drop, empty, no backups |
| `backup-target` | destination writable from here, snapshots available |

Each event carries `severity`, `kind`, `source_label`, `path`, `message`, and `evidence` with pseudonyms only. They score 0 and say nothing about a client, so `respond` never bans on them. They are meant for alerting and for keeping a record.

## Exit codes

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `baseline`, `verify`, `inspect`, `check-target` | nothing at `--fail-on` (high) or above | a finding at `--fail-on` or above (`baseline` writes the manifest anyway) | error: missing source or key, unreadable format, manifest made with another key, bad configuration |
| `show` | read | the signature does not match | error |

## Limits

- **Signatures, not proof.** The content patterns find common webshells and droppers. A careful intruder writes code that matches none of them. File changes against a known-good manifest are the stronger signal, and they need a baseline you actually reviewed.
- **Core files have no reference.** Without the network there is no check against official checksums (`wp core verify-checksums` does that). A baseline made after a compromise accepts the compromise; `pattern-accepted` means accepted, not clean.
- **Only part of each file is searched.** Patterns are searched in the first 2 MiB (`scan_bytes`), and PHP inside large non-PHP files is found only in that range. Gzipped files inside an archive are hashed but not searched, except SQL dumps. Nested archives are not opened.
- **Formats.** No zstd, 7z or rar (not in the standard library); pipe them through stdin as tar or SQL. No pg_dump custom format; convert it to plain SQL first. Encrypted zip members are hashed by size only. MySQL dumps without `CREATE TABLE` are read with the standard WordPress column order, other platforms need the column names.
- **The SQL reader is not a SQL engine.** It understands what mysqldump, MariaDB and pg_dump write. Hand-written SQL with unusual syntax may be skipped. A statement of a decoded table that cannot be read, and any statement longer than `max_statement` (256 MiB), is skipped and reported as a `parse-problem`.
- **Administrators.** WordPress roles are read from `capabilities`. A custom role that holds `manage_options` without being called `administrator` is not counted. Neither are users who are admins through a plugin's own tables, or Magento ACL roles. Drupal's `administrator` role name is configurable; per-role permissions are not read.
- **Scheduled tasks** are read from the file backup only. Tasks that live elsewhere are not seen: Action Scheduler queues in WooCommerce tables, Magento `cron_schedule`, a cron service outside the backup.
- **Windows sources.** Directory sources on Windows carry no POSIX modes, so the mode checks are skipped there. Archives keep their modes.
- **check-target** sees local paths and mounted directories only. A cloud bucket's Object Lock, a borg server's append-only mode or a remote snapshot policy are not visible from here; check them where they live. Writability comes from `os.access`, which can be wrong on network file systems with server-side ACLs. `lsattr` needs Linux and a file system that supports the attributes.
- **Not validated on large real backups yet.** The streaming design keeps memory bounded by one SQL statement and one file head, but timing on multi-gigabyte sites has not been measured.
