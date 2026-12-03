#!/usr/bin/env python3
"""llmnr-guard: measure and watch LLMNR/NBT-NS name resolution on your own segment.

Three modes.

  probe    send queries for names that do not exist and report who answers.
           Runs unprivileged. Any answer to a random name means a poisoner or
           a wildcard responder lives on this segment.
  detect   passive listener on udp/5355 (root or CAP_NET_BIND_SERVICE). Logs
           every query and answer and flags poison-shaped patterns: one host
           answering many distinct names, two hosts answering the same name,
           answers claiming an address that is not the answerer's own, and
           unusually long TTLs.
  capture  same listener, no alerting. Records every packet as JSONL for lab
           analysis, for example next to Responder or Inveigh runs.

Exit codes: 0 no findings, 1 findings, 2 usage or operational error.

Authorized testing only. Use against systems you own or are permitted to test.
"""

import argparse
import json
import os
import random
import select
import signal
import socket
import string
import struct
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone

VERSION = "0.1.0"

LLMNR_PORT = 5355
LLMNR_GROUP = "224.0.0.252"
NBT_PORT = 137
NBT_BCAST = "255.255.255.255"

QTYPES = {1: "A", 28: "AAAA", 33: "SRV", 0x20: "NB", 0x21: "NBSTAT"}


def qtype_name(t):
    return QTYPES.get(t, "type%d" % t)


def die(msg):
    print("error: %s" % msg, file=sys.stderr)
    raise SystemExit(2)


# ---------------------------------------------------------------- wire format

def _read_rbt_name(data, off):
    """Read one RFC 4795 RBT-encoded name. Returns (labels, new_off), or
    (None, start_off) on anything malformed. LLMNR forbids compression
    pointers, so a pointer is malformed here, never a crash."""
    labels = []
    start = off
    while True:
        if off >= len(data):
            return None, start
        n = data[off]
        off += 1
        if n == 0:
            return labels, off
        if n & 0xC0:
            return None, start
        if off + n > len(data):
            return None, start
        labels.append(data[off:off + n])
        off += n
        if len(labels) > 16:
            return None, start


def _labels_to_name(labels):
    parts = []
    for b in labels:
        try:
            parts.append(b.decode("utf-8"))
        except UnicodeDecodeError:
            parts.append(b.decode("latin-1"))
    return ".".join(parts) if parts else "<root>"


def parse_llmnr(data):
    """Parse an LLMNR message. Returns a dict, or None when malformed."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 12:
        return None
    data = bytes(data)
    qid, flags, qd, an, ns, ar = struct.unpack("!6H", data[:12])
    if qd > 8 or an > 16 or ns > 16 or ar > 16:
        return None
    off = 12
    questions = []
    for _ in range(qd):
        labels, off = _read_rbt_name(data, off)
        if labels is None or off + 4 > len(data):
            return None
        qtype, qclass = struct.unpack("!2H", data[off:off + 4])
        off += 4
        questions.append({"name": _labels_to_name(labels), "qtype": qtype,
                          "qclass": qclass})
    answers = []
    for _ in range(an + ns + ar):
        labels, off = _read_rbt_name(data, off)
        if labels is None or off + 10 > len(data):
            return None
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        if off + rdlen > len(data):
            return None
        rdata = data[off:off + rdlen]
        off += rdlen
        claimed = []
        if rtype == 1 and rdlen == 4:
            claimed.append(socket.inet_ntoa(rdata))
        elif rtype == 28 and rdlen == 16:
            claimed.append(socket.inet_ntop(socket.AF_INET6, rdata))
        answers.append({"name": _labels_to_name(labels), "rtype": rtype,
                        "ttl": ttl, "claimed": claimed})
    return {
        "proto": "llmnr",
        "qid": qid,
        "is_response": bool(flags & 0x8000),
        "opcode": (flags >> 11) & 0xF,
        "conflict": bool(flags & 0x0400),
        "truncated": bool(flags & 0x0200),
        "tentative": bool(flags & 0x0100),
        "rcode": flags & 0xF,
        "questions": questions,
        "answers": answers,
    }


def encode_llmnr_name(name):
    out = b""
    for part in name.split("."):
        raw = part.encode("utf-8")
        if not 1 <= len(raw) <= 63:
            raise ValueError("label must be 1..63 bytes: %r" % part)
        out += bytes([len(raw)]) + raw
    if len(out) + 1 > 255:
        raise ValueError("name too long")
    return out + b"\x00"


def build_llmnr_query(name, qtype=1, qid=None):
    if qid is None:
        qid = random.randrange(0x10000)
    pkt = struct.pack("!6H", qid, 0x0000, 1, 0, 0, 0)
    pkt += encode_llmnr_name(name)
    pkt += struct.pack("!2H", qtype, 1)
    return qid, pkt


def build_llmnr_answer(qid, name, qtype, addr, ttl=120):
    pkt = struct.pack("!6H", qid, 0x8000, 1, 1, 0, 0)
    pkt += encode_llmnr_name(name)
    pkt += struct.pack("!2H", qtype, 1)
    if qtype == 1:
        rdata = socket.inet_aton(addr)
    elif qtype == 28:
        rdata = socket.inet_pton(socket.AF_INET6, addr)
    else:
        rdata = b"\x00" * 4
    pkt += encode_llmnr_name(name)
    pkt += struct.pack("!HHIH", qtype, 1, ttl, len(rdata)) + rdata
    return pkt


def encode_netbios_name(name, suffix=0x20):
    """First-level encoding, RFC 1001 section 14.1. 16 bytes of name padded
    with spaces, suffix in byte 16, each nibble sent as A..P."""
    raw = name.upper().encode("ascii", "replace")[:15]
    raw = raw + b" " * (15 - len(raw)) + bytes([suffix & 0xFF])
    out = bytearray()
    for b in raw:
        out.append(ord("A") + (b >> 4))
        out.append(ord("A") + (b & 0xF))
    return bytes(out)


def decode_netbios_name(enc):
    if len(enc) != 32:
        return None
    raw = bytearray()
    for i in range(0, 32, 2):
        hi = enc[i] - ord("A")
        lo = enc[i + 1] - ord("A")
        if not (0 <= hi <= 15 and 0 <= lo <= 15):
            return None
        raw.append((hi << 4) | lo)
    name = bytes(raw[:15]).rstrip(b" ").decode("ascii", "replace")
    return "%s<%02X>" % (name, raw[15])


def parse_nbt(data):
    """Parse an NBT-NS (NetBIOS name service) message. Returns a dict, or
    None when malformed."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 12:
        return None
    data = bytes(data)
    qid, flags, qd, an, ns, ar = struct.unpack("!6H", data[:12])
    if qd > 8 or an > 16 or ns > 16 or ar > 16:
        return None
    off = 12

    def read_encoded_name():
        nonlocal off
        if off >= len(data):
            return None
        ln = data[off]
        off += 1
        if ln != 32:
            return None
        if off + 33 > len(data):
            return None
        enc = data[off:off + 32]
        off += 32
        if data[off] != 0:
            return None
        off += 1
        return decode_netbios_name(enc)

    questions = []
    for _ in range(qd):
        name = read_encoded_name()
        if name is None or off + 4 > len(data):
            return None
        qtype, qclass = struct.unpack("!2H", data[off:off + 4])
        off += 4
        questions.append({"name": name, "qtype": qtype, "qclass": qclass})
    answers = []
    for _ in range(an + ns + ar):
        name = read_encoded_name()
        if name is None or off + 10 > len(data):
            return None
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        if off + rdlen > len(data):
            return None
        rdata = data[off:off + rdlen]
        off += rdlen
        claimed = []
        if rtype == 0x20 and rdlen >= 6:
            for i in range(0, rdlen - 5, 6):
                claimed.append(socket.inet_ntoa(rdata[i + 2:i + 6]))
        answers.append({"name": name, "rtype": rtype, "ttl": ttl,
                        "claimed": claimed})
    return {
        "proto": "nbt",
        "qid": qid,
        "is_response": bool(flags & 0x8000),
        "opcode": (flags >> 11) & 0xF,
        "broadcast": bool(flags & 0x0020),
        "questions": questions,
        "answers": answers,
    }


def build_nbt_query(name, suffix=0x20, qtype=0x20, qid=None, flags=0x0100):
    if qid is None:
        qid = random.randrange(0x10000)
    pkt = struct.pack("!6H", qid, flags, 1, 0, 0, 0)
    pkt += bytes([32]) + encode_netbios_name(name, suffix) + b"\x00"
    pkt += struct.pack("!2H", qtype, 1)
    return qid, pkt


# ------------------------------------------------------------------ detector

class Detector:
    """Heuristic checks over query/answer events.

    A healthy host answers LLMNR queries for its own name and nothing else.
    A poisoner answers everything, fast. So the shape of the traffic gives
    the poisoner away without needing to know who owns what:

      poison-shape  one source answering many distinct names (HIGH)
      conflict      two or more sources answering the same name (MEDIUM)
      mismatch      answer claims an address that is not the answerer's (MEDIUM)
      long-ttl      answer TTL above the ceiling (LOW)
    """

    def __init__(self, window=10.0, distinct_threshold=5, max_ttl=120):
        self.window = float(window)
        self.distinct_threshold = int(distinct_threshold)
        self.max_ttl = float(max_ttl)
        self._source_names = defaultdict(list)
        self._name_sources = defaultdict(dict)
        self._alerted = {}

    def _once(self, key, now, alert):
        """Emit an alert at most once per re-alert interval (10 windows)."""
        last = self._alerted.get(key)
        if last is not None and now - last < self.window * 10:
            return []
        self._alerted[key] = now
        alert["ts"] = now
        return [alert]

    def _prune(self, now):
        for src in list(self._source_names):
            live = [(t, n) for t, n in self._source_names[src]
                    if now - t <= self.window]
            if live:
                self._source_names[src] = live
            else:
                del self._source_names[src]
        for key in list(self._name_sources):
            live = {s: t for s, t in self._name_sources[key].items()
                    if now - t <= self.window}
            if live:
                self._name_sources[key] = live
            else:
                del self._name_sources[key]

    def feed(self, ev):
        now = float(ev.get("ts") or time.time())
        self._prune(now)
        alerts = []
        if ev.get("kind") != "answer":
            return alerts
        src = ev.get("source") or "<unknown>"
        name = (ev.get("name") or "<unknown>").lower()
        qtype = ev.get("qtype") or 0

        self._source_names[src].append((now, name))
        distinct = {n for _, n in self._source_names[src]}
        if len(distinct) >= self.distinct_threshold:
            alerts += self._once(("shape", src), now, {
                "type": "poison-shape",
                "severity": "HIGH",
                "source": src,
                "detail": ("answered %d distinct names within a %gs window "
                           "(threshold %d). A legitimate host answers only "
                           "its own name." % (len(distinct), self.window,
                                              self.distinct_threshold)),
            })

        by_name = self._name_sources[(name, qtype)]
        by_name[src] = now
        if len(by_name) >= 2:
            others = sorted(s for s in by_name if s != src)
            alerts += self._once(("conflict", name, qtype), now, {
                "type": "conflict",
                "severity": "MEDIUM",
                "source": src,
                "detail": ("name %s (%s) answered by %s and %s within %gs"
                           % (ev.get("name"), qtype_name(qtype),
                              ", ".join(others), src, self.window)),
            })

        for ip in ev.get("claimed") or []:
            if ip != src:
                alerts += self._once(("mismatch", src, ip), now, {
                    "type": "mismatch",
                    "severity": "MEDIUM",
                    "source": src,
                    "detail": ("claims %s is at %s but the answer came from "
                               "%s" % (ev.get("name"), ip, src)),
                })

        ttl = ev.get("ttl")
        if ttl is not None and ttl > self.max_ttl:
            alerts += self._once(("ttl", src, name), now, {
                "type": "long-ttl",
                "severity": "LOW",
                "source": src,
                "detail": ("%s answered with ttl %ds (ceiling %ds)"
                           % (ev.get("name"), int(ttl), int(self.max_ttl))),
            })
        return alerts


def events_from_packet(pkt, source, ts):
    """Turn one parsed packet into query/answer events. A response only
    yields answer events, a query only query events."""
    evs = []
    if pkt["is_response"]:
        for a in pkt["answers"]:
            if a["name"] is None:
                continue
            evs.append({"kind": "answer", "proto": pkt["proto"],
                        "name": a["name"], "qtype": a["rtype"],
                        "source": source, "claimed": a["claimed"],
                        "ttl": a["ttl"], "ts": ts})
    else:
        for q in pkt["questions"]:
            if q["name"] is None:
                continue
            evs.append({"kind": "query", "proto": pkt["proto"],
                        "name": q["name"], "qtype": q["qtype"],
                        "source": source, "ts": ts})
    return evs


def render_event(ev):
    if ev["kind"] == "query":
        return "[INFO] q %s %s (%s) from %s" % (
            ev["proto"], ev["name"], qtype_name(ev["qtype"]), ev["source"])
    claimed = ", ".join(ev.get("claimed") or []) or "none"
    ttl = ev.get("ttl")
    return "[INFO] a %s %s (%s) -> %s from %s ttl %s" % (
        ev["proto"], ev["name"], qtype_name(ev["qtype"]), claimed,
        ev["source"], "n/a" if ttl is None else ttl)


def render_alert(alert):
    return "[%s] %s: %s" % (alert["severity"], alert["type"], alert["detail"])


# ------------------------------------------------------------------- capture

class JsonlWriter:
    def __init__(self, path):
        self.fh = open(path, "a", encoding="utf-8")

    def write(self, obj):
        obj = dict(obj)
        if "ts" in obj and not isinstance(obj["ts"], str):
            obj["iso"] = datetime.fromtimestamp(
                obj["ts"], timezone.utc).isoformat(timespec="milliseconds")
        self.fh.write(json.dumps(obj, default=str) + "\n")
        self.fh.flush()

    def close(self):
        self.fh.close()


class Listener:
    """UDP listener for LLMNR (and optionally NBT-NS). Joining the multicast
    group only makes sense on a wildcard bind, so loopback lab binds skip it."""

    def __init__(self, bind_ip="0.0.0.0", port=LLMNR_PORT, group=LLMNR_GROUP,
                 nbt_port=None):
        self.entries = []
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((bind_ip or "0.0.0.0", port))
        if (not bind_ip or bind_ip == "0.0.0.0") and group:
            mreq = struct.pack("4s4s", socket.inet_aton(group),
                               socket.inet_aton("0.0.0.0"))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        self.entries.append(("llmnr", s))
        if nbt_port:
            s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s2.bind((bind_ip or "0.0.0.0", nbt_port))
            self.entries.append(("nbt", s2))

    def poll(self, timeout=0.3):
        """Receive whatever arrives. Returns a list of
        (proto, parsed_or_None, source_ip, ts, raw_bytes)."""
        ready, _, _ = select.select([s for _, s in self.entries], [], [],
                                    timeout)
        out = []
        for s in ready:
            proto = next(p for p, ss in self.entries if ss is s)
            data, addr = s.recvfrom(65535)
            parser = parse_llmnr if proto == "llmnr" else parse_nbt
            try:
                pkt = parser(data)
            except Exception:
                pkt = None
            out.append((proto, pkt, addr[0], time.time(), data))
        return out

    def close(self):
        for _, s in self.entries:
            s.close()


def open_listener(args):
    try:
        return Listener(bind_ip=args.bind_ip, port=args.port,
                        group=args.group,
                        nbt_port=args.nbt_port if args.nbt_ns else None)
    except PermissionError:
        die("binding udp/%d needs root or CAP_NET_BIND_SERVICE "
            "(try sudo, or --port N with a high port for lab use)" % args.port)
    except OSError as exc:
        die("cannot bind %s:%d: %s" % (args.bind_ip or "0.0.0.0", args.port,
                                       exc.strerror or exc))


# --------------------------------------------------------------------- probe

def _random_label():
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=12))


def _check_range(value, lo, hi, flag):
    if not lo <= value <= hi:
        die("%s must be between %s and %s" % (flag, lo, hi))
    return value


def cmd_probe(args):
    _check_range(args.count, 1, 100, "--count")
    _check_range(args.wait, 0.1, 60, "--wait")
    if args.name:
        try:
            encode_llmnr_name(args.name)
        except ValueError as exc:
            die("invalid --name: %s" % exc)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL,
                        struct.pack("B", 1))
    except OSError:
        pass
    sock.bind(("0.0.0.0", 0))

    if args.name:
        names = [args.name] * args.count
        label_kind = args.name
    else:
        names = [_random_label() for _ in range(args.count)]
        label_kind = "random"

    print("llmnr-guard %s probe" % VERSION)
    print("target: udp %s:%d, %d %s-name queries, wait %.1fs%s" % (
        args.group, args.port, args.count, label_kind, args.wait,
        " + nbt-ns broadcast on udp/%d" % args.nbt_port if args.nbt_ns else ""))

    sent = {}
    queries_sent = 0
    for name in names:
        qid, pkt = build_llmnr_query(name)
        sent[qid] = (name, time.time())
        try:
            sock.sendto(pkt, (args.group, args.port))
            queries_sent += 1
        except OSError as exc:
            die("sending to %s:%d failed: %s" % (args.group, args.port,
                                                 exc.strerror or exc))
        if args.nbt_ns:
            nqid, npkt = build_nbt_query(name.split(".")[0][:15])
            sent[("nbt", nqid)] = (name, time.time())
            try:
                sock.sendto(npkt, (args.bcast, args.nbt_port))
                queries_sent += 1
            except OSError as exc:
                print("[INFO] nbt-ns broadcast failed: %s"
                      % (exc.strerror or exc))

    writer = JsonlWriter(args.out) if args.out else None
    responders = {}
    nbt_responders = {}
    deadline = time.time() + args.wait
    while time.time() < deadline:
        sock.settimeout(max(0.05, deadline - time.time()))
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            break
        except OSError:
            break
        ts = time.time()
        pkt = parse_llmnr(data)
        bucket = responders
        if pkt is None:
            pkt = parse_nbt(data)
            bucket = nbt_responders
        if pkt is None or not pkt["is_response"]:
            continue
        key = pkt["qid"] if pkt["proto"] == "llmnr" else ("nbt", pkt["qid"])
        if key not in sent:
            continue
        name, t0 = sent[key]
        rtt_ms = (ts - t0) * 1000.0
        claimed = []
        for a in pkt["answers"]:
            claimed.extend(a["claimed"])
        entry = bucket.setdefault(addr[0], {"claimed": set(), "names": set(),
                                            "rtts": []})
        entry["claimed"].update(claimed)
        entry["names"].add(name)
        entry["rtts"].append(rtt_ms)
        print("[INFO] responder %s claimed %s (rtt %.1fms, name %s)" % (
            addr[0], ", ".join(claimed) or "none", rtt_ms, name))
        if writer:
            rec = {"kind": "answer", "proto": pkt["proto"], "name": name,
                   "source": addr[0], "claimed": claimed, "ts": ts}
            writer.write(rec)

    finding = False
    mismatches = []
    if args.name:
        if responders or nbt_responders:
            for src, entry in list(responders.items()) + \
                    list(nbt_responders.items()):
                ips = ", ".join(sorted(entry["claimed"])) or "no address"
                print("[INFO] %s -> %s (from %s)" % (args.name, ips, src))
                for ip in entry["claimed"]:
                    if ip != src:
                        mismatches.append((src, ip))
        else:
            print("[INFO] no answer for %s: nothing on this segment claims "
                  "that name via LLMNR/NBT-NS" % args.name)
        for src, ip in mismatches:
            finding = True
            print("[MEDIUM] mismatch: %s claims %s is at %s but answered "
                  "from %s" % (src, args.name, ip, src))
    else:
        all_r = list(responders.items()) + list(nbt_responders.items())
        if all_r:
            finding = True
            print("[HIGH] llmnr exposure: %d host(s) answered random-name "
                  "queries" % len(all_r))
            print("[INFO] verdict: a host that answers a name nobody owns is "
                  "a poisoner or wildcard responder; check what %s is"
                  % ", ".join(sorted(src for src, _ in all_r)))
        else:
            print("[INFO] no responder answered: LLMNR/NBT-NS looks disabled "
                  "or filtered on this segment")

    resp_out = [
        {"ip": src,
         "claimed": sorted(entry["claimed"]),
         "names": sorted(entry["names"]),
         "rtt_ms_min": round(min(entry["rtts"]), 1)}
        for src, entry in list(responders.items()) + list(nbt_responders.items())
    ]
    print("[INFO] summary: queries=%d answers=%d responders=%d"
          % (queries_sent, sum(len(e["rtts"]) for e in
                               list(responders.values()) +
                               list(nbt_responders.values())), len(resp_out)))
    if args.json:
        print(json.dumps({
            "mode": "probe", "group": args.group, "port": args.port,
            "count": args.count, "wait_s": args.wait,
            "queries_sent": queries_sent, "responders": resp_out,
            "finding": finding,
        }))
    if writer:
        writer.close()
    return 1 if finding else 0


# ---------------------------------------------------------------- listener loop

def run_listener(args, alerting):
    ln = open_listener(args)
    det = Detector(window=args.window,
                   distinct_threshold=args.distinct_threshold,
                   max_ttl=args.max_ttl) if alerting else None
    writer = JsonlWriter(args.out) if args.out else None
    counts = {"queries": 0, "answers": 0, "malformed": 0, "alerts": 0}
    alerts_all = []
    running = [True]

    def stop(*_):
        running[0] = False

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, stop)
        except (ValueError, OSError):
            pass

    label = "detect" if alerting else "capture"
    print("llmnr-guard %s %s" % (VERSION, label))
    print("listening udp/%s:%d (group %s)%s" % (
        args.bind_ip or "0.0.0.0", args.port, args.group,
        " + nbt-ns udp/%d" % args.nbt_port if args.nbt_ns else ""))
    start = time.time()
    try:
        while running[0]:
            if args.max_seconds and time.time() - start >= args.max_seconds:
                break
            for proto, pkt, src, ts, raw in ln.poll(0.3):
                if pkt is None:
                    counts["malformed"] += 1
                    continue
                for ev in events_from_packet(pkt, src, ts):
                    counts["queries" if ev["kind"] == "query"
                           else "answers"] += 1
                    print(render_event(ev), flush=True)
                    if writer:
                        rec = dict(ev)
                        rec["raw_hex"] = raw.hex()
                        writer.write(rec)
                    if det is not None:
                        for alert in det.feed(ev):
                            counts["alerts"] += 1
                            alerts_all.append(alert)
                            print(render_alert(alert), flush=True)
                            if writer:
                                writer.write(dict(alert, kind="alert"))
    finally:
        ln.close()
        if writer:
            writer.close()

    print("[INFO] summary: %s queries=%d answers=%d alerts=%d malformed=%d "
          "(ran %.1fs)" % (label, counts["queries"], counts["answers"],
                           counts["alerts"], counts["malformed"],
                           time.time() - start))
    if args.json:
        print(json.dumps({
            "mode": label, "queries": counts["queries"],
            "answers": counts["answers"], "alerts": counts["alerts"],
            "malformed": counts["malformed"],
            "alert_list": alerts_all,
            "finding": bool(alerts_all) if alerting else False,
        }))
    if alerting:
        return 1 if alerts_all else 0
    return 0


def cmd_detect(args):
    _check_range(args.window, 0.5, 3600, "--window")
    _check_range(args.distinct_threshold, 2, 1000, "--distinct-threshold")
    _check_range(args.max_ttl, 1, 86400, "--max-ttl")
    if args.max_seconds:
        _check_range(args.max_seconds, 0.5, 86400, "--max-seconds")
    return run_listener(args, alerting=True)


def cmd_capture(args):
    if args.max_seconds:
        _check_range(args.max_seconds, 0.5, 86400, "--max-seconds")
    return run_listener(args, alerting=False)


# ---------------------------------------------------------------------- cli

def build_parser():
    p = argparse.ArgumentParser(
        prog="llmnr-guard",
        description="Measure and watch LLMNR/NBT-NS name resolution. "
                    "Authorized testing only: use against systems you own "
                    "or are permitted to test.")
    p.add_argument("--version", action="version",
                   version="llmnr-guard %s" % VERSION)
    sub = p.add_subparsers(dest="mode", required=True)

    pp = sub.add_parser("probe", help="query random names, report responders")
    pp.add_argument("--count", type=int, default=5,
                    help="queries to send (1..100, default 5)")
    pp.add_argument("--wait", type=float, default=2.0,
                    help="seconds to listen for answers (0.1..60, default 2)")
    pp.add_argument("--name", default=None,
                    help="query this exact name instead of random ones")
    pp.add_argument("--group", default=LLMNR_GROUP,
                    help="LLMNR multicast group (default 224.0.0.252)")
    pp.add_argument("--port", type=int, default=LLMNR_PORT,
                    help="LLMNR udp port (default 5355)")
    pp.add_argument("--nbt-ns", action="store_true",
                    help="also send NBT-NS broadcast name queries")
    pp.add_argument("--nbt-port", type=int, default=NBT_PORT,
                    help="NBT-NS udp port (default 137)")
    pp.add_argument("--bcast", default=NBT_BCAST,
                    help="NBT-NS broadcast address (default 255.255.255.255)")
    pp.add_argument("--out", default=None, help="append answers to a JSONL file")
    pp.add_argument("--json", action="store_true", help="print a JSON summary")
    pp.set_defaults(func=cmd_probe)

    pd = sub.add_parser(
        "detect",
        help="passive listener, flags poison-shaped answer patterns")
    pd.add_argument("--bind-ip", default="0.0.0.0")
    pd.add_argument("--port", type=int, default=LLMNR_PORT,
                    help="LLMNR udp port (default 5355, needs privileges)")
    pd.add_argument("--group", default=LLMNR_GROUP)
    pd.add_argument("--nbt-ns", action="store_true",
                    help="also watch NBT-NS on udp/137")
    pd.add_argument("--nbt-port", type=int, default=NBT_PORT)
    pd.add_argument("--window", type=float, default=10.0,
                    help="heuristic window in seconds (default 10)")
    pd.add_argument("--distinct-threshold", type=int, default=5,
                    help="distinct names from one source before poison-shape "
                         "(default 5)")
    pd.add_argument("--max-ttl", type=float, default=120,
                    help="answer TTL ceiling in seconds (default 120)")
    pd.add_argument("--max-seconds", type=float, default=None,
                    help="stop after this many seconds (default: run until "
                         "Ctrl-C)")
    pd.add_argument("--out", default=None, help="write events+alerts as JSONL")
    pd.add_argument("--json", action="store_true", help="print a JSON summary")
    pd.set_defaults(func=cmd_detect)

    pc = sub.add_parser(
        "capture", help="passive listener, records everything as JSONL")
    pc.add_argument("--bind-ip", default="0.0.0.0")
    pc.add_argument("--port", type=int, default=LLMNR_PORT)
    pc.add_argument("--group", default=LLMNR_GROUP)
    pc.add_argument("--nbt-ns", action="store_true")
    pc.add_argument("--nbt-port", type=int, default=NBT_PORT)
    pc.add_argument("--max-seconds", type=float, default=None)
    pc.add_argument("--out", default="llmnr-guard-capture.jsonl")
    pc.add_argument("--json", action="store_true")
    pc.set_defaults(func=cmd_capture)
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("", flush=True)
        return 0


if __name__ == "__main__":
    sys.exit(main())
