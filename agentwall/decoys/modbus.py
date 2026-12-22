# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Modbus/TCP decoy for OT labs: a fake controller that logs every read and write.

Lab and segmented networks only: never put it on a production OT network,
where a scanner or an operator tool that finds it can confuse people
watching the process. It controls nothing.

MBAP frames are parsed (transaction id, protocol 0, length, unit id) and
these function codes answered from a fake register bank:

  1, 2   read coils, read discrete inputs
  3, 4   read holding registers, read input registers
  5, 6   write single coil, write single register
  15, 16 write multiple coils, write multiple registers
  43/14  read device identification (generic vendor strings from the config)

Writes are accepted and remembered in a small bounded table shared by all
connections, so a later read shows them, as a real device would. Other
function codes get exception 1, addresses past the bank exception 2, unit
ids that are not configured exception 11 (gateway target did not respond).

Each connection is one event with the function codes used, the ranges
read and the writes made. Flags: any write, a scan of many unit ids or
registers, and device identification reads (fingerprinting).
"""

import math
import struct
import threading
from collections import Counter, OrderedDict

READS = {1: "read-coils", 2: "read-discrete-inputs", 3: "read-holding-registers", 4: "read-input-registers"}
WRITES = {5: "write-coil", 6: "write-register", 15: "write-coils", 16: "write-registers"}
NAMES = dict(READS)
NAMES.update(WRITES)
NAMES[43] = "read-device-id"


def options(cfg):
    units = []
    for u in cfg.list("modbus", "unit_ids", "1"):
        try:
            v = int(u)
        except ValueError:
            raise ValueError("[modbus] unit_ids must be numbers 0-255")
        if not 0 <= v <= 255:
            raise ValueError("[modbus] unit_ids must be numbers 0-255")
        units.append(v)
    return {"units": set(units), "registers": max(16, min(65536, cfg.int("modbus", "registers", 1000))),
            "ident": [cfg.get("modbus", "vendor", "Example Automation"),
                      cfg.get("modbus", "product_code", "EX-PLC-100"),
                      cfg.get("modbus", "revision", "V2.4.1"),
                      cfg.get("modbus", "vendor_url", "http://www.example.com"),
                      cfg.get("modbus", "product_name", "Process controller"),
                      cfg.get("modbus", "model_name", "PC-100"),
                      cfg.get("modbus", "application_name", "Pump station 2")],
            "scan_units": cfg.int("modbus", "scan_units", 5), "scan_registers": cfg.int("modbus", "scan_registers", 500),
            "max_requests": cfg.int("modbus", "max_requests", 2000), "bank": Bank()}


class Bank:
    """Fake process values plus whatever clients wrote (bounded)."""

    def __init__(self, max_written=4096):
        self.written = OrderedDict()
        self.max_written = max_written
        self.lock = threading.Lock()

    def reg(self, kind, unit, addr):
        with self.lock:
            v = self.written.get((kind, unit, addr))
        if v is not None:
            return v
        if kind in ("coil", "discrete"):
            return 1 if (addr * 7 + unit) % 5 == 0 else 0
        base = (addr * 37 + unit * 11) % 400
        return int(200 + base + 50 * math.sin(addr / 3.0)) & 0xFFFF

    def write(self, kind, unit, addr, value):
        with self.lock:
            self.written[(kind, unit, addr)] = value
            self.written.move_to_end((kind, unit, addr))
            while len(self.written) > self.max_written:
                self.written.popitem(last=False)


def exception(fc, code):
    return bytes([fc | 0x80, code])


def pack_bits(bits):
    out = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        if b:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


def device_id(opts, data):
    if len(data) < 3 or data[0] != 0x0E:
        return exception(43, 3)
    code, obj = data[1], data[2]
    if code not in (1, 2, 3, 4):
        return exception(43, 3)
    ident = opts["ident"]
    if code == 4:
        if obj >= len(ident):
            return exception(43, 2)
        ids = [obj]
    else:
        ids = list(range(0, 3 if code == 1 else len(ident)))
    body = b""
    for i in ids:
        v = ident[i].encode("ascii", "replace")[:64]
        body += bytes([i, len(v)]) + v
    return bytes([43, 0x0E, code, 0x82, 0, 0, len(ids)]) + body


def answer(opts, unit, pdu, rec):
    """The response PDU for one request PDU; rec collects what happened."""
    fc = pdu[0]
    data = pdu[1:]
    rec["fc"][NAMES.get(fc, "fc-%d" % fc)] += 1
    size = opts["registers"]
    bank = opts["bank"]
    if fc == 43:
        rec["device_id"] = True
        return device_id(opts, data)
    if fc in READS:
        if len(data) < 4:
            return exception(fc, 3)
        addr, qty = struct.unpack(">HH", data[:4])
        limit = 2000 if fc in (1, 2) else 125
        if not 1 <= qty <= limit:
            return exception(fc, 3)
        if addr + qty > size:
            rec["out_of_range"] += 1
            return exception(fc, 2)
        if len(rec["read_addrs"]) < 70000:
            rec["read_addrs"].update(range(addr, addr + qty))
        if len(rec["reads"]) < 20:
            rec["reads"].append([fc, addr, qty])
        if fc in (1, 2):
            kind = "coil" if fc == 1 else "discrete"
            bits = [bank.reg(kind, unit, a) for a in range(addr, addr + qty)]
            b = pack_bits(bits)
            return bytes([fc, len(b)]) + b
        kind = "holding" if fc == 3 else "input"
        vals = [bank.reg(kind, unit, a) for a in range(addr, addr + qty)]
        return bytes([fc, 2 * qty]) + struct.pack(">%dH" % qty, *vals)
    if fc in (5, 6):
        if len(data) < 4:
            return exception(fc, 3)
        addr, value = struct.unpack(">HH", data[:4])
        if addr >= size:
            rec["out_of_range"] += 1
            return exception(fc, 2)
        if fc == 5:
            if value not in (0x0000, 0xFF00):
                return exception(fc, 3)
            bank.write("coil", unit, addr, 1 if value else 0)
        else:
            bank.write("holding", unit, addr, value)
        rec["write_count"] += 1
        if len(rec["writes"]) < 20:
            rec["writes"].append({"fc": fc, "unit": unit, "addr": addr, "values": [value]})
        return bytes([fc]) + data[:4]
    if fc in (15, 16):
        if len(data) < 5:
            return exception(fc, 3)
        addr, qty, n = struct.unpack(">HHB", data[:5])
        vals = data[5:5 + n]
        limit = 1968 if fc == 15 else 123
        if not 1 <= qty <= limit or len(vals) != n or (fc == 16 and n != 2 * qty) or \
                (fc == 15 and n != (qty + 7) // 8):
            return exception(fc, 3)
        if addr + qty > size:
            rec["out_of_range"] += 1
            return exception(fc, 2)
        if fc == 16:
            values = list(struct.unpack(">%dH" % qty, vals))
            for i, v in enumerate(values):
                bank.write("holding", unit, addr + i, v)
        else:
            values = [(vals[i // 8] >> (i % 8)) & 1 for i in range(qty)]
            for i, v in enumerate(values):
                bank.write("coil", unit, addr + i, v)
        rec["write_count"] += 1
        if len(rec["writes"]) < 20:
            rec["writes"].append({"fc": fc, "unit": unit, "addr": addr, "qty": qty, "values": values[:8]})
        return bytes([fc]) + struct.pack(">HH", addr, qty)
    return exception(fc, 1)


async def handle(server, s, opts):
    rec = {"fc": Counter(), "reads": [], "writes": [], "write_count": 0, "read_addrs": set(), "units": set(),
           "requests": 0, "out_of_range": 0, "device_id": False, "bad_frames": 0}
    info = {}
    s.summary = ("decoy-modbus", 50, False, info, {})
    try:
        while rec["requests"] < opts["max_requests"]:
            head = await s.read_exactly(7)
            tid, pid, length, unit = struct.unpack(">HHHB", head)
            if pid != 0 or length < 2 or length > 254:
                rec["bad_frames"] += 1
                return
            pdu = await s.read_exactly(length - 1)
            rec["requests"] += 1
            rec["units"].add(unit)
            if unit not in opts["units"] and not (unit in (0, 255) and len(opts["units"]) == 1):
                rec["fc"]["other-unit"] += 1
                resp = exception(pdu[0], 0x0B)
            else:
                resp = answer(opts, unit, pdu, rec)
            await s.send(struct.pack(">HHHB", tid, 0, len(resp) + 1, unit) + resp)
    finally:
        units = sorted(rec["units"])
        flags = []
        if rec["write_count"]:
            flags.append("write")
        if len(units) >= opts["scan_units"]:
            flags.append("unit-scan")
        if len(rec["read_addrs"]) >= opts["scan_registers"] or rec["out_of_range"] >= 10:
            flags.append("register-scan")
        if rec["device_id"]:
            flags.append("device-id")
        info.update({"requests": rec["requests"], "function_codes": dict(rec["fc"]), "unit_ids": units[:32],
                     "distinct_unit_ids": len(units), "registers_read": len(rec["read_addrs"]),
                     "reads": rec["reads"], "writes": rec["writes"], "write_count": rec["write_count"],
                     "out_of_range": rec["out_of_range"], "flags": flags})
        if rec["bad_frames"]:
            info["bad_frames"] = rec["bad_frames"]
        high = bool(rec["write_count"]) or "unit-scan" in flags or "register-scan" in flags
        score = 100 if rec["write_count"] else (90 if high else (70 if rec["requests"] else 50))
        s.summary = ("decoy-modbus", score, high, info, {})
