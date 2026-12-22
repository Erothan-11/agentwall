# netwatch

`agentwall netwatch` reads the logs your firewalls, flow exporters and honeypots already write, and finds the network side of an intrusion: a host that starts probing its neighbours, a sweep of SSH, RDP, SMB or WinRM, a fan-out to dozens of internal peers, a reach into the OT network. Agents driven by a language model do this recon too, and they leave a timing signature: bursts at machine speed separated by pauses of a few seconds while the model decides what to do next.

- **Scan detection** from firewall and flow logs: horizontal, vertical, block and slow scans, sweeps of management and OT ports, lateral movement, reaches into OT zones. Internal sources are first-class. Unlike `detect`, nothing here skips private ranges; you name the scanners and busy servers instead.
- **Honeypots**: Cowrie and OpenCanary logs turned into `honeypot-*` events, with passwords never kept and commands redacted, plus an agent verdict for Cowrie sessions.

It is a **detector**. It reads files or stdin. It never contacts a firewall, exporter or honeypot, never changes a rule, and never opens a socket. The only writes are its own reports and event files.

Reference settings: [examples/netwatch.ini](../examples/netwatch.ini). Signatures (management and OT ports, discovery noise, OpenCanary codes, agent phrasing): [signatures/netwatch.ini](../signatures/netwatch.ini). Samples of every format: [examples/netwatch/](../examples/netwatch/), written by `tests/make_netwatch_sample.py`.

```
agentwall netwatch scan    LOG ...             analyse once (cron, CI); --honeypot FILE adds Cowrie/OpenCanary
agentwall netwatch watch   LOG ...             follow text logs, report findings as they appear
agentwall netwatch explain ADDRESS LOG ...     everything known about one source
agentwall netwatch ingest  FILE ...            Cowrie and OpenCanary logs only
agentwall netwatch formats                     the formats read
```

`scan` and `ingest` take `--json`, `-o FILE`, `--emit FILE` (append events), `--fail-on high|medium|low|none` (exit 1 at that level or above; default `medium`), `--no-alert`, `--since/--until` and `--verbose`. Low findings are hidden from the text report unless `--verbose` is given. They are always in `--json` and in the events. Logs can be globs, `.gz` or `-` for stdin. A Cowrie or OpenCanary file given as a LOG is recognised and read as a honeypot log. Options go before the positional arguments, as with `detect`.

```
agentwall netwatch scan -c /etc/agentwall/netwatch.ini /var/log/firewall/*.log /var/log/zeek/conn.log
agentwall netwatch scan --year 2026 --json examples/netwatch/* > report.json
agentwall netwatch explain -c netwatch.ini 10.10.5.23 /var/log/firewall/fw.log
agentwall netwatch ingest --emit /var/log/agentwall/netwatch.jsonl /var/lib/cowrie/log/cowrie.json
```

## Formats

The format is detected per line, so a central syslog file with several vendors mixed works. `--format` pins one. Syslog headers (BSD, RFC 5424, ISO as written by `journalctl -o short-iso` or rsyslog) are read first. Times without a zone are taken as UTC. Lines without a year get `--year` (or `[sources] year`, or the current year).

| Format | What is read | How to get it |
|---|---|---|
| `netfilter` | iptables or nftables `LOG`/`log` lines: `IN= OUT= SRC= DST= PROTO= SPT= DPT=` and TCP flags. The prefix decides the action (`DROP`, `REJECT`, `BLOCK`, `ACCEPT`). A lone `SYN` marks a probe. | `-j LOG --log-prefix "FWD-DROP: "` or `log prefix "nft-input-drop "` on drop rules. Then `/var/log/kern.log`, `journalctl -k -o short-iso`, or a syslog server. |
| `filterlog` | pfSense and OPNsense `filterlog` CSV: interface, action, IPv4 and IPv6, ports, TCP flags. | Status > System Logs > Settings > remote syslog, "Firewall events". |
| `fortigate` | `type="traffic"` key=value logs: `srcip dstip srcport dstport proto action sentpkt rcvdpkt eventtime tz devname`. `deny`, `ip-conn`, `server-rst` with no reply, and `timeout` with no packets back count as failed. | `config log syslogd setting`, format default. Log denied traffic in the implicit deny policy. |
| `paloalto` | PAN-OS TRAFFIC syslog CSV by position (PAN-OS 10/11 layout), or a CSV export with a header row (Monitor > Traffic > Export CSV). Denies, drops, resets, and `aged-out` or `incomplete` sessions with no packets received count as failed. | Syslog server profile, format BSD or IETF, default payload. |
| `stormshield` | SNS `l_filter`, `l_connection` and `l_alarm` key=value logs: `src srcport dst dstport ipproto action tz fw logtype`. A connection with `rcvd=0` counts as unanswered. | Logs and reports > syslog, with "Filter" logs on for the rules that matter (they are off by default). |
| `checkpoint` | Log Exporter output: syslog with `[key:"value"; ...]`, key=value, CEF and LEEF (`src dst s_port service proto action origin time`). | `cp_log_export add name ... target-server ... format syslog` (or cef, leef). |
| `cef` | Generic CEF (`src dst spt dpt proto act rt`), escapes handled, and LEEF 1.0/2.0 (`src dst srcPort dstPort proto action devTime`). | Any appliance or SIEM forwarder that writes CEF or LEEF. |
| `zeek` | `conn.log` as TSV with its `#fields` header, or JSON lines. `conn_state` S0, REJ, RSTOS0, SH and SHR mean no answer. History `S` alone marks a probe. | Zeek on a SPAN port or tap; `LogAscii::use_json=T` for JSON. |
| `netflow` | NetFlow v5, v9 and IPFIX, binary: a classic pcap of the export traffic, or raw datagrams one after another. Templates are kept per exporter and domain. Data before its template is counted and skipped. A lone `SYN` in the flags marks a probe. | `tcpdump -i any -w flows.pcap udp port 2055` next to the collector. nfcapd files: use `nfdump -o csv`. |
| `nfdump-csv` | `nfdump -r FILE -o csv`: `ts sa da sp dp pr flg`. The summary lines at the end are skipped. | `nfdump -R /var/cache/nfdump -o csv > flows.csv`. |
| `aws-vpc` | VPC Flow Logs, default version 2 format, or any custom format with its header line (`pkt-srcaddr`, `tcp-flags` used when present). `NODATA` and `SKIPDATA` are skipped. `REJECT` counts as failed. | Flow logs to S3 (text). Download the objects and read them as `.gz`. |
| `azure-nsg` | NSG flow logs v1/v2 (`properties.flows[].flows[].flowTuples`, only `B` tuples counted) and VNet flow logs (`flowRecords.flows[].flowGroups[].flowTuples`, `B` and `D`). Whole documents, pretty-printed or not. | Storage account blobs `PT1H.json`. Download them (up to 256 MiB each). |
| `gcp-vpc` | VPC flow logs and Firewall Rules Logging as JSON lines (Cloud Logging export): `jsonPayload.connection`, `disposition DENIED`. | A log sink to Cloud Storage or `gcloud logging read --format=json` lines. |

What counts as **failed**: denied, dropped, rejected or reset by the firewall; a connection the log says was never answered; a TCP attempt with SYN alone. Formats that only log one direction without answers (NetFlow, nfdump, AWS accepted flows) leave it unknown, and the SYN-only flag carries the weight. **Answered** attempts (the log says packets came back) take points off scans: a backup server or a load balancer reaching forty hosts on one port is a client of those hosts, not a probe.

**Aggregated formats.** AWS, Azure and GCP records cover up to a minute or more, so their timing is not judged. The other signals still apply. NetFlow first-switched times are per flow and are judged.

## Zones

Zones name your network. Each `[zone:NAME]` has `cidrs` and a `role`: `it`, `user`, `server`, `dmz`, `mgmt`, `ot`, `guest`, `lab` or `other`. The most specific CIDR wins. Zones change the scoring in two ways:

- `ot`: any attempt from a source outside every OT zone to a host inside one is an `ot` finding, unless the source is in `[allow] ot_gateways` (jump hosts, historians, engineering workstations you name). OT protocol ports (Modbus 502, S7 102, DNP3 20000, EtherNet/IP 44818 and 2222, BACnet 47808, IEC 104 2404, OPC UA 4840 and others in `[ot-ports]`) add points wherever they show up.
- `server`, `dmz`, `mgmt`, `ot`: a source in these zones that scans or fans out gets `initiator` points. Servers answer connections; they rarely start sweeps.

Addresses in RFC 1918, CGNAT, link local and ULA are internal. Zones and `[internal] networks` add to that, so you can list public ranges you use inside.

```ini
[zone:servers]
cidrs = 10.77.0.0/16
role = server

[zone:ot]
cidrs = 10.50.0.0/16
role = ot

[allow]
scanners = 10.40.0.10
monitoring = 10.40.0.20
busy = 10.77.0.30
destinations = 10.77.0.10 10.77.0.11
ot_gateways = 10.40.0.50
```

## Findings

| Kind | Event type | When |
|---|---|---|
| `hscan` | `netwatch-hscan` | one port on `hscan_hosts` (20) hosts within `window` (10m) |
| `vscan` | `netwatch-vscan` | `vscan_ports` (15) ports on one host within the window |
| `block` | `netwatch-block` | at least `block_hosts` (8) hosts and `block_ports` (6) ports, with two or more ports per host, in one window. This replaces `hscan`/`vscan` for that source. |
| `slow` | `netwatch-slow` | `slow_targets` (40) host:port pairs within `slow_window` (24h), at least `failed_ratio` of them failing, from a source with no fast finding |
| `sweep` | `netwatch-sweep` | management or OT ports on `sweep_hosts` (5) hosts within the window. This is left out when an `hscan` or `block` finding already covers it. |
| `lateral` | `netwatch-lateral` | an internal source with `lateral_peers` (20) internal peers in one window. It is reported only when no scan covers it; otherwise the jump is added to the scan. |
| `ot` | `netwatch-ot` | any reach into an OT zone from outside it, except OT gateways |

Signals and their default points (`[score]`):

| Signal | Points | Meaning |
|---|---|---|
| base | 40-70 | the finding itself: `hscan`/`vscan` 50, `block` 60, `slow` 45, `sweep` 55, `lateral` 40, `ot` 70 |
| `extra-targets` | up to 20 | 10 per multiple of the threshold above it |
| `failed` | 15 | at least 60% of the attempts in the window failed |
| `answered` | -25 | at least 80% were answered (scans only) |
| `management` | 10 | SSH, RDP, SMB, WinRM, SNMP, IPMI, databases, Docker, Kubernetes ... (`[management-ports]`) |
| `ot-ports` | 15 | industrial and building protocols (`[ot-ports]`) |
| `initiator` | 15 | the source sits in a server, DMZ, management or OT zone |
| `sudden` | 25 | the peak of internal peers is at least `lateral_ratio` (4) times the median of the source's other windows in the input (3 or more windows needed) |
| `fast` | 10 | median gap between new targets at or below `fast_gap` (0.25 s), or more than 4 new targets per second with 1 s timestamps |
| `regular` | 10 | gaps with variation below `regular_cv` (0.3): a timer |
| `paced` | 10 | `min_bursts` (3) bursts of gaps under `burst_gap` (0.6 s) separated by pauses of `think_min` to `think_max` (2-90 s): the pace of an agent that sends a few probes, reads the result and decides |

With `[netwatch] alert = 60` and `high = 80`, a score of 80 or more is high, 60-79 medium, the rest low. A plain 20-host sweep with no failure information scores 50 (low). An unanswered SSH sweep scores 75-95. A reach into OT on Modbus scores 85-100.

`explain ADDRESS` prints the peaks of every metric for one source (hosts on one port, ports on one host, pairs, management hosts, internal peers, the peer counts of its other windows), its top ports, zone and allowlist status, and every signal with its points. Use it when tuning a threshold.

## False positives

Most noise on an internal network comes from software doing its job:

- **Vulnerability scanners and discovery tools** (Nessus, OpenVAS, Qualys agents doing discovery, Lansweeper, nmap from the security team): list them in `[allow] scanners`. Their flows are dropped and counted in the stats line. `explain` says so.
- **Monitoring and NMS** (Zabbix, PRTG, LibreNMS, Nagios, SNMP pollers, ping checks): `[allow] monitoring`.
- **Backup jobs** (Veeam, Bacula, Bareos, restic servers pulling), **configuration management** (Ansible, Puppet, Salt), **patching** (WSUS, SCCM), **jump hosts**: `[allow] busy`. Busy sources never get lateral findings. Their scans still count, and answered attempts score low anyway.
- **AD and DC chatter**: clients talk to domain controllers on 53, 88, 135, 389, 445 and 3268 all the time, and DCs replicate with each other. List the DCs, DNS, NTP, proxies and file servers in `[allow] destinations`. Flows to them stop counting, except on management ports. If DCs fan out to every member for Group Policy or SCCM, add them to `busy` too.
- **Discovery protocols**: NetBIOS, SSDP, mDNS, LLMNR, WS-Discovery and DHCP (UDP ports in `[noise]`), multicast and broadcast are never counted.
- **Load balancers and health checks**: they reach every pool member on one port. Their attempts are answered, so they score low. Add them to `pairs` (`10.77.0.5>10.77.4.0/24:8080`) to drop them.
- **Printers, IP phones, IoT**: some sweep their subnet on boot. Use a zone with role `other` and raise thresholds, or add pairs.
- **NAT**: behind a NAT the firewall sees one address for many hosts. Feed the logs from the inside interface, or Zeek on the inside.

Run in report-only mode for at least a week before wiring alerts, and read every high finding with `explain`.

## Honeypots: Cowrie and OpenCanary

Nobody has a reason to touch a honeypot. Every interaction is a high-confidence signal, and from an internal address it is close to certain. Base scores are `[honeypots] internal_score` (95) and `external_score` (65). For OpenCanary, the points of each log type in `[opencanary]` scale that base (an internal SMB file open: 95 x 0.95 = 90). For Cowrie, a bare connection gets 25 less than the base, and commands (+15), downloads or uploads (+20) and port forwarding (+15) add to it.

What is kept: addresses, ports, usernames, the SSH client version and HASSH, download URLs and SHA-256, commands after redaction (the `host` redactor plus `mysql -p...` and `sshpass -p`). What is never kept: passwords, SNMP communities, VNC responses and every OpenCanary field whose name looks secret. They become `{"length": N, "digest": "sha256:..."}`. Note that a digest of a common password can be found from a word list; the length and digest are there to group attempts, not to protect a password that was weak to begin with. The tests check every output (text, JSON, explain and events) for the fake passwords of the samples.

**Agent hint for Cowrie sessions** (`honeypot-agent`, from `agent_min` = 50 points). It is reported apart from the session finding, with its own signals:

| Signal | Points | Meaning |
|---|---|---|
| `think-then-burst` | 25 | two or more times, a pause of 2-90 s followed by commands less than 0.6 s apart: the model thinks, then sends a batch |
| `steady-pauses` | 15 | most gaps are multi-second pauses with little variation |
| `phrasing:*` | 5-20 | narration comments (`# Let me check ...`), `echo "--- users ---"` separators, commands that read like requests (`please list ...`), heredocs, inline Python, `2>/dev/null` everywhere, `head -n`, `jq` (`[agent-commands]`) |
| `recon-sequence` | 15 | five or more of: identity, system, processes, network, files, users, privesc, secrets, environment, cloud metadata, resources, cron, outbound (`[recon-commands]`) |
| `chained` | 10 | most commands chained with `&&` or `;` and stderr silenced, none mistyped |
| `client-library` | 10 | an SSH client used by agent tooling (paramiko, AsyncSSH, Go, libssh, russh, ssh2, JSch; `[agent-clients]`) |

A person exploring a honeypot types slowly, mistypes and varies; a script fires everything at once with no pauses. The pattern in between is what the hint looks for. It is a hint: tune `agent_min` on your own sessions.

OpenCanary log types (from `opencanary/logger.py`): 2000-2001 FTP, 3000-3003 HTTP, 4000-4002 SSH, 5000 SMB file open, 5001-5005 port scans (SYN, nmap OS, NULL, XMAS, FIN), 6001-6002 Telnet, 7001 HTTP proxy, 8001 and 9003 MySQL, 9001-9002 MSSQL, 10001 TFTP, 11001 NTP monlist, 12001 VNC, 13001 SNMP, 14001 RDP, 15001 SIP, 16001 Git, 17001 Redis, 18001-18005 TCP banner, 19001 LLMNR, 20001 MongoDB. Types 1000-1006 (boot, messages, ping) are ignored. Change points or add your own `LOG_USER_*` codes in `[opencanary]`.

Setup:

- **Cowrie**: the JSON output is on by default (`[output_jsonlog]` in `cowrie.cfg`, file `var/log/cowrie/cowrie.json`). Read it with `netwatch ingest`, or follow it with `netwatch watch --honeypot var/log/cowrie/cowrie.json`. Inside a network, put Cowrie on an address in a server range with a name that invites a look (`backup-01`), and never forward it to the real SSH.
- **OpenCanary**: in `opencanary.conf`, keep the file handler (`"logger": {"class": "PyLogger", ... "file": {"class": "logging.FileHandler", "filename": "/var/tmp/opencanary.log"}}`), enable the modules you want (`ssh.enabled`, `smb.enabled` with Samba full audit, `portscan.enabled` with its iptables rules) and set `device.node_id`. Then point `--honeypot` or `[sources] honeypot_logs` at the file.
- Keep honeypots out of monitoring, backup and inventory scans, or allowlist those sources in the honeypot itself. Their touches look exactly like an attacker's.

## Events and alerts

`--emit FILE` (or `[netwatch] events_out`) appends one JSON line per finding in the shared event format: source `netwatch`, type `netwatch-<kind>` or `honeypot-<service>` / `honeypot-agent`, `client` the source address, `score` the finding's score, signal `netwatch` or `honeypot`, and the finding in `evidence` (with `kind`, `level`, `high`, `actionable`, the signals, the window, sample hosts and ports, zone and timing). `detect --events`, a SIEM or `respond` can read them. `[alerts]` sends ntfy, webhook or mail messages through the respond notifier for findings at `[alerts] level` (high by default). It deduplicates and caps them per hour.

`watch` follows text logs like `tail -F` (rotation and truncation handled, starting at the end unless `--from-start`). Every `--interval` seconds it analyses the flows of the last `slow_window` it has seen, and reports a finding once, or again when its score rises by 10 or more. Binary NetFlow files are read by `scan`, not followed.

## Acting on internal sources

netwatch reports. With `[respond] signal = yes`, findings of the kinds in `[respond] kinds` (default `hscan vscan block sweep honeypot`) at `min_level` or above are marked `actionable`. `agentwall respond` then gives the address a `netwatch` or `honeypot` signal, which respond.ini rules can use:

```ini
# respond.ini
[rule:internal-scan]
signals = netwatch honeypot
min_score = 90
action = alert
```

Read this before going further:

- **Banning an internal host can stop production.** The source of a scan is often a server, a build agent, a print server or an engineering laptop, and blocking it on the core firewall can take down whatever depends on it. Start with `action = alert`. Move to `ban` only for user ranges, with short TTLs, after weeks of report-only use.
- respond refuses private ranges unless its `[safety] allow_private = yes`. Keep it that way unless you have decided otherwise. That rail stays on whatever netwatch says.
- **OT must never be auto-blocked.** Nothing about a source in an OT zone, and no `ot` finding, is ever marked actionable, whatever the settings. A blocked HMI, historian or PLC can stop a line, damage equipment or remove a safety function. Findings about OT go to the people who run the plant, and any containment there is a manual decision taken with them.
- `[respond] never` lists sources that must never be actionable: domain controllers, hypervisors, storage, core network.
- Lateral and slow findings are left out of `kinds` by default. They need a person to judge them.

## Limits

- The thresholds are a starting point. They were set against the fabricated samples and common sense, not against weeks of real traffic. Run report-only and tune per zone.
- `sudden` compares a source with its own windows in the same input. There is no long-term per-host baseline across runs yet.
- Parsers follow the published field layouts. Real exports differ by version and options (custom FortiGate fields, PAN-OS custom log formats, Check Point fields renamed by Log Exporter mapping, OPNsense label formats), and only the fabricated samples have been read so far.
- NetFlow: no pcapng, no IP fragment reassembly (fragmented export datagrams are skipped and counted), no options templates (sampling rates are not applied), IPFIX enterprise and biflow reverse elements are skipped. Raw v9 dumps are walked by record count; prefer pcap for v9.
- Azure and GCP aggregate records; their timing is not judged. AWS logs accepted flows without saying whether they were answered.
- `watch` keeps flows in memory up to `max_flows` and re-analyses the whole buffer at each interval. For very large networks, run `scan` from cron over hourly files instead.
- Cowrie agent hints are heuristics, tuned on fabricated sessions. Keystroke timing from tty logs is not read.
