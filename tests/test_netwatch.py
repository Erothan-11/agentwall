# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""netwatch: every firewall and flow log parser, NetFlow v5/v9/IPFIX in raw dumps
and pcap, scan, sweep, lateral and OT detection on the samples, allowlists,
timing verdicts, Cowrie and OpenCanary with secrets kept out of every output,
the respond hand-off and the command line."""

import contextlib
import gzip
import io
import json
import os
import shutil
import tempfile
import unittest

from helpers import ROOT

import make_netwatch_sample as sample
from agentwall import cli, events
from agentwall.netwatch import detect, flows, honeypots, netflow, output
from agentwall.netwatch.config import Config

EX = os.path.join(ROOT, "examples", "netwatch")
INI = os.path.join(ROOT, "examples", "netwatch.ini")
T0 = sample.T0


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def one(line, year=2026, fmt="auto"):
    got = flows.Reader("t", fmt, year).line(line)
    assert got, "not parsed: %r" % line
    return got[0]


def all_logs():
    return sorted(os.path.join(EX, n) for n in os.listdir(EX))


class Parsers(unittest.TestCase):
    def test_netfilter_syslog_journal_and_nft(self):
        f = one("Dec 14 10:01:00 fw1 kernel: [5060.000001] IPTABLES-DROP: IN=eth1 OUT=eth2 SRC=10.10.5.23 "
                "DST=10.77.1.1 LEN=60 TOS=0x00 TTL=63 ID=1 DF PROTO=TCP SPT=40000 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0")
        self.assertEqual((f.src, f.dst, f.sport, f.dport, f.proto, f.action, f.syn, f.fmt),
                         ("10.10.5.23", "10.77.1.1", 40000, 22, "tcp", "deny", True, "netfilter"))
        self.assertEqual(f.t, T0 + 60)
        f = one("2026-12-14T10:30:00+0000 fw1 kernel: nft-input-drop IN=eth0 OUT= SRC=198.51.100.7 DST=10.30.0.5 "
                "LEN=40 PROTO=TCP SPT=33000 DPT=23 WINDOW=1024 RES=0x00 SYN URGP=0")
        self.assertEqual((f.action, f.dport, f.t), ("deny", 23, T0 + 1800))
        f = one("Dec 14 10:00:00 fw1 kernel: [UFW ALLOW] IN=eth0 OUT= SRC=10.0.0.1 DST=10.0.0.2 PROTO=UDP SPT=1 DPT=53")
        self.assertEqual((f.action, f.syn), ("allow", None))
        f = one("Dec 14 10:00:00 fw1 kernel: IN=eth0 OUT= SRC=2001:db8::1 DST=2001:db8::2 PROTO=ICMPv6 TYPE=128")
        self.assertEqual((f.proto, f.dport, f.action), ("icmp6", None, None))

    def test_filterlog_v4_v6_and_rfc5424(self):
        f = one("<134>Dec 14 10:02:00 pf1.example.net filterlog[2211]: 5,,,1000000103,igb1,match,block,in,4,0x0,,64,1,0,"
                "DF,6,tcp,60,10.10.7.8,10.77.2.5,51000,1,0,S,100000,,64240,,mss")
        self.assertEqual((f.src, f.dst, f.sport, f.dport, f.action, f.syn, f.device, f.szone),
                         ("10.10.7.8", "10.77.2.5", 51000, 1, "deny", True, "pf1.example.net", "igb1"))
        f = one('<134>1 2026-12-14T10:05:00+00:00 opn1.example.net filterlog 4120 - [meta sequenceId="1"] 92,,,abc,em0,'
                'match,block,in,6,0x00,0x00000,64,tcp,6,40,2001:db8:10::5,2001:db8:20::9,50000,22,0,S,1,,1024,,')
        self.assertEqual((f.src, f.dst, f.dport, f.action, f.t), ("2001:db8:10::5", "2001:db8:20::9", 22, "deny", T0 + 300))
        f = one("<134>Dec 14 10:02:00 pf1 filterlog[1]: 80,,,1000002620,igb0,match,pass,out,4,0x0,,64,1,0,DF,17,udp,76,"
                "10.10.7.20,10.77.0.11,123,123,56")
        self.assertEqual((f.proto, f.action, f.syn), ("udp", "allow", None))

    def test_fortigate(self):
        base = ('date=2026-12-14 time=11:00:00 devname="fgt1" devid="FGT00EXAMPLE" tz="+0100" type="traffic" '
                'subtype="forward" srcip=10.1.1.1 srcport=5000 dstip=10.2.2.2 dstport=445 proto=6 ')
        f = one(base + 'action="deny" sentpkt=1 rcvdpkt=0')
        self.assertEqual((f.action, f.failed, f.device, f.t), ("deny", True, "fgt1", T0))
        self.assertEqual(one(base + 'action="close" rcvdpkt=4').failed, False)
        self.assertEqual(one(base + 'action="timeout" rcvdpkt=0').failed, True)
        self.assertEqual(one(base + 'action="server-rst" rcvdpkt=1').failed, True)
        self.assertEqual(one(base.replace("tz=\"+0100\" ", "") + 'eventtime=1797242400000000000 action="accept"').t, T0)
        self.assertIsNone(flows.Reader("t").line(base.replace('type="traffic"', 'type="event"') + 'action="deny"'))

    def test_paloalto_syslog_and_export(self):
        line = open(os.path.join(EX, "paloalto.log"), encoding="utf-8").readline()
        f = one(line)
        self.assertEqual((f.src, f.dst, f.dport, f.action, f.failed, f.szone, f.dzone, f.device),
                         ("10.10.9.9", "10.50.1.10", 502, "deny", True, "users", "ot", "pa1.example.net"))
        self.assertEqual(f.t, T0 + 600)
        rd = flows.Reader("t")
        self.assertEqual(rd.line("Receive Time,Type,Source address,Destination address,Source Port,Destination Port,"
                                 "IP Protocol,Action,Packets Received,Session End Reason,Application"), [])
        f = rd.line("2026/12/14 10:00:00,TRAFFIC,10.1.1.1,10.2.2.2,50000,3389,tcp,allow,0,aged-out,incomplete")[0]
        self.assertEqual((f.dport, f.action, f.failed, f.t), (3389, "allow", True, T0))

    def test_stormshield(self):
        f = one('id=firewall time="2026-12-14 11:00:00" fw="SNEXAMPLE00001" tz=+0100 ipproto=tcp src=203.0.113.77 '
                'srcport=41000 dst=10.30.0.1 dstport=22 action=block logtype="filter"')
        self.assertEqual((f.src, f.dport, f.action, f.failed, f.device, f.t), ("203.0.113.77", 22, "deny", True,
                                                                              "SNEXAMPLE00001", T0))
        f = one('id=firewall time="2026-12-14 10:00:00" fw="SN1" tz=+0000 ipproto=tcp src=10.1.1.1 srcport=1 '
                'dst=10.2.2.2 dstport=443 sent=10 rcvd=0 action=pass logtype="connection"')
        self.assertEqual((f.action, f.failed), ("allow", True))

    def test_checkpoint_syslog_cef_leef(self):
        f = one('<134>1 2026-12-14T10:00:00Z cpgw1.example.net CheckPoint 2850 - [action:"Drop"; ifdir:"inbound"; '
                'origin:"10.0.0.254"; time:"1797242400"; dst:"10.77.8.1"; proto:"6"; s_port:"50000"; service:"22"; '
                'src:"10.10.12.4"]')
        self.assertEqual((f.src, f.dst, f.sport, f.dport, f.action, f.device, f.fmt, f.t),
                         ("10.10.12.4", "10.77.8.1", 50000, 22, "deny", "10.0.0.254", "checkpoint", T0))
        f = one("<14>Dec 14 10:40:00 fw2 CEF:0|Check Point|VPN-1 & FireWall-1|Check Point|Log|Drop|Unknown|act=Drop "
                "rt=1797244800000 src=10.10.30.3 dst=10.77.0.99 spt=50000 dpt=23 proto=6")
        self.assertEqual((f.fmt, f.action, f.dport, f.proto, f.t), ("checkpoint", "deny", 23, "tcp", T0 + 2400))
        f = one("LEEF:2.0|Check Point|VPN-1 & FireWall-1|1.0|Drop|^|src=10.10.30.4^dst=10.77.0.98^srcPort=50001^"
                "dstPort=23^proto=6^action=Drop^devTime=1797244801000")
        self.assertEqual((f.src, f.dport, f.action, f.t), ("10.10.30.4", 23, "deny", T0 + 2401))
        f = one("LEEF:1.0|Example|FW|1.0|deny|src=10.1.1.1\tdst=10.2.2.2\tdstPort=80\tproto=TCP\taction=block")
        self.assertEqual((f.dst, f.dport, f.action), ("10.2.2.2", 80, "deny"))

    def test_cef_extension_escapes_and_spaces(self):
        ext = flows.cef_extension(r"src=10.0.0.1 msg=a b\=c d dst=10.0.0.2 cs1=x\\y")
        self.assertEqual(ext, {"src": "10.0.0.1", "msg": "a b=c d", "dst": "10.0.0.2", "cs1": "x\\y"})
        f = one(r"CEF:0|Ven\|dor|FW|1|1|Name|3|src=10.0.0.1 dst=10.0.0.2 dpt=22 act=blocked msg=x\=y")
        self.assertEqual((f.action, f.dport), ("deny", 22))

    def test_zeek_tsv_and_json(self):
        rd = flows.Reader("t")
        got = []
        for line in open(os.path.join(EX, "zeek-conn.log"), encoding="utf-8"):
            got.extend(rd.line(line) or [])
        self.assertEqual(len(got), 35)
        f = got[0]
        self.assertEqual((f.src, f.dport, f.failed, f.syn, f.t), ("10.10.14.2", 3389, True, True, T0 + 1500))
        self.assertFalse(got[-1].failed)
        f = one(json.dumps({"ts": T0, "id.orig_h": "10.0.0.1", "id.orig_p": 1, "id.resp_h": "10.0.0.2",
                            "id.resp_p": 80, "proto": "tcp", "conn_state": "REJ", "history": "Sr"}))
        self.assertEqual((f.action, f.failed, f.fmt), ("deny", True, "zeek"))
        f = one(json.dumps({"ts": "2026-12-14T10:00:00.5Z", "id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.2",
                            "id.resp_p": 161, "proto": "udp", "conn_state": "S0"}))
        self.assertEqual((f.failed, f.t), (None, T0 + 0.5))

    def test_aws_default_header_and_nodata(self):
        f = one("2 123456789012 eni-0example 10.60.1.15 10.60.2.1 49000 22 6 1 60 1797244500 1797244560 REJECT OK")
        self.assertEqual((f.src, f.dst, f.dport, f.proto, f.action, f.t), ("10.60.1.15", "10.60.2.1", 22, "tcp", "deny",
                                                                          T0 + 2100))
        self.assertIsNone(flows.Reader("t").line("2 123456789012 eni-0 - - - - - - - 1 2 - NODATA"))
        rd = flows.Reader("t")
        rd.line("version srcaddr dstaddr dstport protocol start action tcp-flags")
        f = rd.line("5 10.0.0.1 10.0.0.2 3389 6 1797242400 ACCEPT 2")[0]
        self.assertEqual((f.dport, f.action, f.syn), (3389, "allow", True))

    def test_azure_nsg_v2_and_vnet(self):
        nsg = {"records": [{"time": "2026-12-14T10:00:00Z", "properties": {"Version": 2, "flows": [
            {"rule": "DefaultRule_DenyAllInBound", "flows": [{"mac": "00005E005301", "flowTuples": [
                "1797242400,203.0.113.5,10.0.0.4,40000,3389,T,I,D,B,,,,",
                "1797242401,10.0.0.4,198.51.100.9,40001,443,T,O,A,C,3,300,4,400"]}]}]}}]}
        got = flows.json_flows(nsg)
        self.assertEqual(len(got), 1)       # C tuples repeat a counted flow
        self.assertEqual((got[0].src, got[0].dport, got[0].action, got[0].proto, got[0].t),
                         ("203.0.113.5", 3389, "deny", "tcp", T0))
        st = {}
        got = list(flows.iter_flows([os.path.join(EX, "azure-vnet-flow.json")], stats=st))
        self.assertEqual(len(got), 23)
        self.assertEqual(sum(1 for f in got if f.action == "deny"), 22)
        self.assertEqual(got[0].t, T0 + 2200)

    def test_gcp_firewall_and_vpc_flows(self):
        got = list(flows.iter_flows([os.path.join(EX, "gcp-firewall.jsonl")]))
        self.assertEqual(len(got), 22)
        self.assertEqual((got[0].action, got[0].dport, got[0].t), ("deny", 6379, T0 + 2300))
        self.assertEqual((got[-1].action, got[-1].t), (None, T0 + 2400))

    def test_nfdump_csv(self):
        got = list(flows.iter_flows([os.path.join(EX, "nfdump.csv")]))
        self.assertEqual(len(got), 8)
        self.assertEqual((got[0].src, got[0].dport, got[0].proto, got[0].t), ("10.10.22.7", 161, "udp", T0 + 2000))
        rd = flows.Reader("t")
        rd.line("ts,te,td,sa,da,sp,dp,pr,flg")
        self.assertTrue(rd.line("2026-12-14 10:00:00,2026-12-14 10:00:00,0,10.0.0.1,10.0.0.2,1,22,TCP,....S.")[0].syn)

    def test_mixed_syslog_file_and_junk(self):
        lines = [open(os.path.join(EX, n), encoding="utf-8").readline() for n in
                 ("netfilter.log", "fortigate.log", "stormshield.log", "checkpoint.log", "paloalto.log")]
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "mixed.log.gz")
            with gzip.open(p, "wt", encoding="utf-8") as f:
                f.write("".join(lines) + "this is not a firewall line\n")
            st = {}
            got = list(flows.iter_flows([p], stats=st, year=2026))
            self.assertEqual(sorted(f.fmt for f in got), sorted(["netfilter", "fortigate", "stormshield", "checkpoint",
                                                                 "paloalto"]))
            self.assertEqual(st["files"][0]["junk"], 1)
            got = list(flows.iter_flows([p], since=T0 + 500, year=2026))
            self.assertTrue(all(f.t >= T0 + 500 for f in got))
        finally:
            shutil.rmtree(d)


class NetFlow(unittest.TestCase):
    FL = [(T0 + i, "10.0.0.1", "10.0.1.%d" % (i + 1), 40000 + i, 22, 6, 0x02, 1) for i in range(4)]

    def test_v5_raw(self):
        data = netflow.v5_datagram(self.FL[:2], secs=int(T0 + 10)) + netflow.v5_datagram(self.FL[2:], secs=int(T0 + 10))
        got = list(netflow.read(io.BytesIO(data)))
        self.assertEqual([f.dst for f in got], ["10.0.1.1", "10.0.1.2", "10.0.1.3", "10.0.1.4"])
        self.assertEqual((got[0].dport, got[0].proto, got[0].syn), (22, "tcp", True))
        self.assertAlmostEqual(got[1].t, T0 + 1, places=2)

    def test_ipfix_template_then_data_and_missing_template(self):
        a = netflow.ipfix_datagram(self.FL[:2], T0 + 5)
        b = netflow.ipfix_datagram(self.FL[2:], T0 + 6, with_template=False)
        st = {}
        got = list(netflow.read(io.BytesIO(b + a + b), st))
        self.assertEqual(len(got), 4)
        self.assertEqual(st["data before template"], 1)
        self.assertAlmostEqual(got[0].t, T0, places=2)

    def test_v9_in_pcap_and_raw(self):
        d = netflow.v9_datagram(self.FL, T0 + 10)
        got = list(netflow.read(io.BytesIO(netflow.pcap_file([d]))))
        self.assertEqual(len(got), 4)
        self.assertEqual((got[0].device, got[3].dst), ("192.0.2.1", "10.0.1.4"))
        self.assertAlmostEqual(got[2].t, T0 + 2, places=2)
        self.assertEqual(len(list(netflow.read(io.BytesIO(d + d)))), 8)

    def test_pcap_ethernet_vlan_big_endian(self):
        import struct
        d = netflow.v5_datagram(self.FL[:1], secs=int(T0 + 5))
        ip_udp = netflow.pcap_file([d])[24 + 16:]
        eth = b"\x00" * 12 + b"\x81\x00" + b"\x00\x0a" + b"\x08\x00" + ip_udp
        pcap = struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + \
            struct.pack(">IIII", int(T0), 0, len(eth), len(eth)) + eth
        got = list(netflow.read(io.BytesIO(pcap)))
        self.assertEqual([f.dst for f in got], ["10.0.1.1"])

    def test_files_and_gzip_through_iter_flows(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "v5.bin.gz")
            with gzip.open(p, "wb") as f:
                f.write(netflow.v5_datagram(self.FL, secs=int(T0 + 10)))
            st = {}
            self.assertEqual(len(list(flows.iter_flows([p], stats=st))), 4)
            self.assertEqual(st["files"][0]["formats"], {"netflow": 4})
        finally:
            shutil.rmtree(d)
        self.assertFalse(netflow.looks_binary(b"Dec 14 10"))


class Samples(unittest.TestCase):
    def test_samples_are_current(self):
        for name, data in sample.files():
            mode = "rb" if isinstance(data, bytes) else "r"
            kw = {} if mode == "rb" else {"encoding": "utf-8", "newline": ""}
            with open(os.path.join(EX, name), mode, **kw) as f:
                self.assertEqual(f.read(), data, "%s is stale: run tests/make_netwatch_sample.py" % name)

    def test_no_real_looking_public_addresses(self):
        import ipaddress
        import re
        doc = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32",
                                                  "10.0.0.0/8", "0.0.0.0/32", "169.254.169.254/32")]
        for name, data in sample.files():
            if isinstance(data, bytes):
                continue
            for m in re.finditer(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", data):
                try:
                    a = ipaddress.ip_address(m.group(1))
                except ValueError:
                    continue
                if a.is_multicast or str(a).startswith("0."):
                    continue
                self.assertTrue(any(a in n for n in doc if n.version == 4), "%s: %s" % (name, a))


class Detection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = Config(INI)
        cls.sigs = cls.cfg.signatures()
        an = detect.Analyser(cls.cfg, cls.sigs)
        an.add_all(flows.iter_flows([p for p in all_logs() if "cowrie" not in p and "opencanary" not in p], year=2026))
        cls.an = an
        cls.findings = an.findings()
        cls.by = {}
        for f in cls.findings:
            cls.by.setdefault(f["client"], {})[f["kind"]] = f

    def kinds(self, src):
        return sorted(self.by.get(src, {}))

    def test_each_story(self):
        self.assertEqual(self.kinds("10.10.5.23"), ["hscan"])
        self.assertEqual(self.kinds("10.10.7.8"), ["vscan"])
        self.assertEqual(self.kinds("10.77.3.14"), ["lateral"])
        self.assertEqual(self.kinds("10.10.9.9"), ["ot"])
        self.assertEqual(self.kinds("203.0.113.77"), ["block"])
        self.assertEqual(self.kinds("10.10.12.4"), ["slow"])
        self.assertEqual(self.kinds("10.10.14.2"), ["hscan"])
        self.assertEqual(self.kinds("10.10.77.5"), ["hscan"])
        self.assertEqual(self.kinds("10.10.21.6"), ["ot"])
        self.assertEqual(self.kinds("10.10.22.7"), ["sweep"])
        for src in ("10.60.1.15", "10.70.0.4", "10.80.0.5"):
            self.assertEqual(self.kinds(src), ["hscan"], src)

    def test_quiet_sources(self):
        for src in ("10.40.0.10", "10.40.0.50", "10.10.14.9", "10.10.21.10", "10.10.5.30", "10.10.7.20"):
            self.assertEqual(self.kinds(src), [], src)
        self.assertEqual(self.an.allowlisted["10.40.0.10"], 100)
        busy = self.by["10.77.0.30"]["hscan"]
        self.assertEqual(busy["level"], "low")
        self.assertIn("answered", [s["name"] for s in busy["signals"]])

    def sig(self, src, kind):
        return {s["name"]: s for s in self.by[src][kind]["signals"]}

    def test_signals(self):
        s = self.sig("10.10.5.23", "hscan")
        self.assertIn("paced", s)
        self.assertIn("management", s)
        self.assertIn("failed", s)
        self.assertIn("fast", self.sig("10.10.7.8", "vscan"))
        self.assertIn("regular", self.sig("10.10.14.2", "hscan"))
        s = self.sig("10.77.3.14", "lateral")
        self.assertIn("sudden", s)
        self.assertIn("initiator", s)
        self.assertIn("ot-ports", self.sig("10.10.9.9", "ot"))
        self.assertEqual(self.by["10.10.9.9"]["ot"]["level"], "high")
        tm = self.by["10.60.1.15"]["hscan"]["timing"]
        self.assertIn("aggregated", tm["note"])

    def test_nothing_actionable_by_default(self):
        self.assertFalse(any(f["actionable"] for f in self.findings))

    def test_respond_opt_in_never_ot(self):
        text = open(INI, encoding="utf-8").read().replace("signal = no", "signal = yes")
        text = text.replace("[zone:ot]\ncidrs = 10.50.0.0/16", "[zone:ot]\ncidrs = 10.50.0.0/16 10.10.9.0/24")
        cfg = Config(INI, text=text)
        an = detect.Analyser(cfg, cfg.signatures())
        an.add_all(flows.iter_flows([os.path.join(EX, n) for n in ("netfilter.log", "paloalto.log", "fortigate.log")],
                                    year=2026))
        by = {(f["client"], f["kind"]): f for f in an.findings()}
        self.assertTrue(by[("10.10.5.23", "hscan")]["actionable"])
        self.assertFalse(by[("10.77.3.14", "lateral")]["actionable"])     # lateral is not in kinds
        self.assertFalse(any(f["actionable"] for f in an.findings() if f["client"].startswith("10.10.9.")))

    def test_explain(self):
        ex = self.an.explain("10.77.3.14")
        self.assertEqual(ex["metrics"]["peaks"]["peers"], 24)
        self.assertEqual(len(ex["metrics"]["peer_windows"]), 18)
        self.assertIsNone(self.an.explain("10.99.99.99"))

    def test_caps(self):
        text = "[netwatch]\nmax_per_source = 10\nmax_flows = 30\n"
        cfg = Config(None, text=text)
        an = detect.Analyser(cfg, cfg.signatures())
        an.add_all(flows.iter_flows([os.path.join(EX, "pfsense-filterlog.log")], year=2026))
        self.assertEqual(len(an.sources["10.10.7.8"].evs), 10)
        self.assertTrue(an.stats["not kept (max_per_source)"] > 0)


class Timing(unittest.TestCase):
    T = Config().t

    def evs(self, ts):
        return [detect.Ev(t, "10.0.0.%d" % (i + 1), 22, True, True, True, False) for i, t in enumerate(ts)]

    def test_fast_regular_paced_and_coarse(self):
        tm = detect.timing(self.evs([i * 0.01 for i in range(30)]), self.T, False, False)
        self.assertIn("fast", tm)
        tm = detect.timing(self.evs([i * 3.0 + 0.5 for i in range(30)]), self.T, False, False)
        self.assertIn("regular", tm)
        self.assertNotIn("fast", tm)
        ts, t = [], 0.5
        for b in range(6):
            for k in range(4):
                ts.append(t)
                t += 0.1
            t += 5 + b * 1.7
        tm = detect.timing(self.evs(ts), self.T, False, False)
        self.assertIn("paced", tm)
        tm = detect.timing(self.evs([0.0] * 40), self.T, True, False)
        self.assertIn("fast", tm)
        tm = detect.timing(self.evs([1.0, 2.0]), self.T, False, False)
        self.assertIn("too few", tm["note"])

    def test_human_paced_not_flagged(self):
        import random
        r = random.Random(7)
        ts, t = [], 0.0
        for _ in range(20):
            t += r.uniform(3, 70)
            ts.append(t)
        tm = detect.timing(self.evs(ts), self.T, False, False)
        self.assertFalse(tm.get("fast") or tm.get("regular") or tm.get("paced"))


class Honeypots(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = Config(INI)
        cls.sigs = cls.cfg.signatures()
        col = honeypots.Collector(cls.cfg, cls.sigs)
        cls.stats = {}
        for k, d in honeypots.read([os.path.join(EX, "cowrie.json"), os.path.join(EX, "opencanary.log")], cls.stats):
            col.add(k, d)
        cls.findings = col.findings()

    def find(self, kind, client):
        return [f for f in self.findings if f["kind"] == kind and f["client"] == client]

    def test_kinds_and_scores(self):
        self.assertEqual(self.stats["cowrie"], 35)
        self.assertEqual(self.stats["opencanary"], 12)
        agent = self.find("honeypot-agent", "10.10.5.23")
        self.assertEqual(len(agent), 1)
        names = {s["name"] for s in agent[0]["signals"]}
        self.assertTrue({"think-then-burst", "recon-sequence", "client-library"} <= names, names)
        self.assertTrue(any(n.startswith("phrasing:") for n in names))
        self.assertEqual(self.find("honeypot-agent", "203.0.113.50"), [])
        ssh = self.find("honeypot-ssh", "10.10.5.23")[0]
        self.assertEqual((ssh["level"], ssh["success"], len(ssh["downloads"])), ("high", True, 1))
        self.assertEqual(self.find("honeypot-ssh", "198.51.100.99")[0]["level"], "low")
        self.assertEqual(self.find("honeypot-smb", "10.10.7.8")[0]["level"], "high")
        ps = self.find("honeypot-portscan", "10.10.5.23")[0]
        self.assertEqual(ps["count"], 7)
        self.assertIn("nmap NULL scan", ps["what"])
        self.assertFalse(any(f["client"] == "" for f in self.findings))        # boot record ignored

    def test_secrets_never_in_any_output(self):
        res = output.result_dict(self.findings, {}, [])
        buf = io.StringIO()
        output.render_json(res, buf)
        from agentwall.report import C
        C.disable()
        output.render_terminal(res, buf, verbose=True)
        for f in self.findings:
            ex = {"client": f["client"], "findings": [f], "metrics": None}
            output.render_explain(ex, buf)
            buf.write(json.dumps(output.to_event(f, "hp1")))
        text = buf.getvalue()
        for pw in sample.FAKE_PASSWORDS:
            self.assertNotIn(pw, text)
        self.assertIn("-p[redacted]", text)
        self.assertIn('"length": 15', text)

    def test_command_redaction(self):
        self.assertEqual(honeypots.command("cd /tmp; mysql -h db -uroot -pX1-EXAMPLE -e 'select 1'"),
                         "cd /tmp; mysql -h db -uroot -p[redacted] -e 'select 1'")
        self.assertNotIn("EXAMPLEpw", honeypots.command("sshpass -p EXAMPLEpw ssh root@10.0.0.1"))
        self.assertIn("[redacted]", honeypots.command("curl -H 'Authorization: Bearer EXAMPLEtoken123456' x"))

    def test_text_redaction_of_logdata(self):
        smb = self.find("honeypot-smb", "10.10.7.8")[0]
        self.assertEqual(smb["samples"][0]["FILENAME"], "budget.xlsx")
        http = self.find("honeypot-http", "203.0.113.60")[0]
        self.assertEqual(set(http["samples"][0]["PASSWORD"]), {"length", "digest"})


class Respond(unittest.TestCase):
    def test_engine_takes_only_actionable_events(self):
        from agentwall.respond.config import Config as RConfig
        from agentwall.respond.engine import Engine
        rc = RConfig(None, text="[respond]\nmode = report-only\n")
        eng = Engine(rc)
        f = {"kind": "hscan", "type": "netwatch-hscan", "client": "10.10.5.23", "score": 95, "level": "high",
             "signals": [{"name": "hscan", "points": 50, "detail": "port ssh on 40 hosts"}], "actionable": False,
             "first": T0, "last": T0 + 60}
        ev = output.to_event(f, "nw1")
        ev["_t"] = events.parse_ts(ev["ts"])
        self.assertEqual(eng.on_event(ev), [])
        f["actionable"] = True
        ev = output.to_event(f, "nw1")
        ev["_t"] = events.parse_ts(ev["ts"])
        subs = eng.on_event(ev)
        self.assertEqual(len(subs), 1)
        self.assertEqual(subs[0].signals["netwatch"].points, 95)
        self.assertTrue(subs[0].signals["netwatch"].high)
        f.update(kind="honeypot-ssh", type="honeypot-ssh")
        ev = output.to_event(f, "nw1")
        ev["_t"] = events.parse_ts(ev["ts"])
        self.assertIn("honeypot", eng.on_event(ev)[0].signals)


class Cli(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_scan_json_emit_and_exit(self):
        emit = os.path.join(self.d, "nw.jsonl")
        code, out, _err = run_cli("netwatch", "scan", "-c", INI, "--year", "2026", "--json", "--emit", emit,
                                  *all_logs())
        self.assertEqual(code, 1)
        res = json.loads(out)
        self.assertEqual(res["summary"]["ot"], 2)
        self.assertTrue(res["summary"]["honeypot"] >= 5)
        evs = list(events.read([emit]))
        self.assertTrue(all(e["source"] == "netwatch" for e in evs))
        self.assertTrue({"netwatch-hscan", "netwatch-ot", "honeypot-agent", "honeypot-ssh"} <= {e["type"] for e in evs})
        for pw in sample.FAKE_PASSWORDS:
            self.assertNotIn(pw, out + open(emit, encoding="utf-8").read())
        code, out, _err = run_cli("netwatch", "scan", "-c", INI, "--year", "2026", "--fail-on", "none", "--no-color",
                                  os.path.join(EX, "netfilter.log"))
        self.assertEqual(code, 0)
        self.assertIn("Horizontal scans", out)

    def test_explain_ingest_formats(self):
        code, out, _ = run_cli("netwatch", "explain", "-c", INI, "--year", "2026", "--no-color", "10.10.5.23",
                               os.path.join(EX, "netfilter.log"), os.path.join(EX, "cowrie.json"))
        self.assertEqual(code, 1)
        self.assertIn("hscan high", out)
        self.assertIn("honeypot-agent", out)
        code, out, _ = run_cli("netwatch", "explain", "-c", INI, "10.40.0.10", os.path.join(EX, "cef.log"))
        self.assertIn("allowlisted", out)
        self.assertEqual(code, 0)
        code, out, _ = run_cli("netwatch", "ingest", "-c", INI, "--json", os.path.join(EX, "opencanary.log"))
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["stats"]["honeypot records"]["opencanary"], 12)
        code, out, _ = run_cli("netwatch", "formats")
        self.assertEqual(code, 0)
        self.assertIn("ipfix", out.lower())

    def test_watch_once(self):
        p = os.path.join(self.d, "fw.log")
        shutil.copy(os.path.join(EX, "netfilter.log"), p)
        emit = os.path.join(self.d, "ev.jsonl")
        code, _out, err = run_cli("netwatch", "watch", "-c", INI, "--year", "2026", "--once", "--emit", emit,
                                  "--no-alert", p)
        self.assertEqual(code, 1)
        self.assertIn("10.10.5.23", err)
        self.assertEqual([e["type"] for e in events.read([emit])], ["netwatch-hscan"])

    def test_bad_config_and_inputs(self):
        bad = os.path.join(self.d, "bad.ini")
        with open(bad, "w") as f:
            f.write("[zone:x]\ncidrs = 10.0.0.0/8\nrole = factory\n")
        code, _o, err = run_cli("netwatch", "scan", "-c", bad, os.path.join(EX, "netfilter.log"))
        self.assertEqual(code, 2)
        self.assertIn("role", err)
        with open(bad, "w") as f:
            f.write("[allow]\nscanner = 10.0.0.1\n")
        code, _o, err = run_cli("netwatch", "scan", "-c", bad, os.path.join(EX, "netfilter.log"))
        self.assertIn("unknown key", err)
        code, _o, err = run_cli("netwatch", "scan", "-c", INI, os.path.join(self.d, "missing.log"))
        self.assertEqual(code, 2)

    def test_alerts_through_notifier(self):
        cfg = Config(INI)
        sent = []

        class N:
            enabled = True

            def __call__(self, kind, title, body, data=None):
                sent.append((kind, title))
                return True
        an = detect.Analyser(cfg, cfg.signatures())
        an.add_all(flows.iter_flows([os.path.join(EX, "paloalto.log")], year=2026))
        self.assertEqual(output.alert(an.findings(), N(), "high", "nw1"), 1)
        self.assertEqual(sent[0][0], "netwatch")
        self.assertIn("10.10.9.9", sent[0][1])


if __name__ == "__main__":
    unittest.main()
