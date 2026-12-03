#!/usr/bin/env python3
"""Lab helper: a friendly LLMNR/NBT-NS responder for tests and demos.

Not a poisoner by default. It answers queries that arrive on the port you
point it at, on loopback unless you say otherwise. Two extra lab modes:

  --push IP:PORT   send unsolicited answer bursts to a listener, the shape
                   a poisoner produces. For testing llmnr-guard detect.
  --mode own       answer only queries for --name (default: answer everything)

usage:
  fake_responder.py --port 55355 --claim 10.0.0.99
  fake_responder.py --push 127.0.0.1:55355 --burst 4 --interval 1 --ttl 300
"""

import argparse
import os
import random
import socket
import string
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import llmnr_guard as lg  # noqa: E402


def random_label():
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=12))


def serve(args):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.bind_ip, args.port))
    print("listening on %s:%d (answers %s as %s, ttl %d)"
          % (args.bind_ip, args.port, args.mode, args.claim, args.ttl),
          flush=True)
    sock.settimeout(0.5)
    while True:
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            continue
        pkt = lg.parse_llmnr(data) or lg.parse_nbt(data)
        if pkt is None or pkt["is_response"]:
            continue
        for q in pkt["questions"]:
            short = q["name"].split("<")[0].split(".")[0]
            if args.mode == "own" and short.lower() != args.name.lower():
                continue
            if pkt["proto"] == "llmnr":
                reply = lg.build_llmnr_answer(pkt["qid"], q["name"], q["qtype"],
                                              args.claim, ttl=args.ttl)
            else:
                rtype = q["qtype"] if q["qtype"] in (0x20, 0x21) else 0x20
                reply = build_nbt_answer(pkt["qid"], q["name"], args.claim,
                                         rtype=rtype, ttl=args.ttl)
            sock.sendto(reply, addr)
            print("answered %s for %s (from %s:%d)"
                  % (q["name"], args.claim, addr[0], addr[1]), flush=True)


def build_nbt_answer(qid, name, addr, rtype=0x20, ttl=120):
    raw = name.upper().encode("ascii", "replace")[:15]
    raw = raw + b" " * (15 - len(raw)) + b"\x20"
    enc = bytearray()
    for b in raw:
        enc.append(ord("A") + (b >> 4))
        enc.append(ord("A") + (b & 0xF))
    pkt = bytearray()
    pkt += lg.struct.pack("!6H", qid, 0x8480, 1, 1, 0, 0)
    pkt += bytes([32]) + bytes(enc) + b"\x00"
    pkt += lg.struct.pack("!2H", rtype, 1)
    rdata = lg.struct.pack("!H", 0) + socket.inet_aton(addr)
    pkt += bytes([32]) + bytes(enc) + b"\x00"
    pkt += lg.struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata
    return bytes(pkt)


def push(args):
    """Unsolicited answer bursts aimed at a listener: the poison shape."""
    host, port = args.push.rsplit(":", 1)
    port = int(port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.bind_ip, 0))
    print("pushing %d-name answer bursts to %s:%d every %.1fs "
          "(claims %s, ttl %d)"
          % (args.burst, host, port, args.interval, args.claim, args.ttl),
          flush=True)
    while True:
        for i in range(args.burst):
            name = random_label()
            qid, _ = lg.build_llmnr_query(name)
            pkt = lg.build_llmnr_answer(qid, name, 1, args.claim, ttl=args.ttl)
            sock.sendto(pkt, (host, port))
            print("pushed answer: %s -> %s" % (name, args.claim), flush=True)
            time.sleep(0.05)
        time.sleep(args.interval)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    p.add_argument("--bind-ip", default="127.0.0.1")
    p.add_argument("--port", type=int, default=55355)
    p.add_argument("--claim", default="127.0.0.1",
                   help="address to claim in answers")
    p.add_argument("--ttl", type=int, default=120)
    p.add_argument("--mode", choices=["any", "own"], default="any")
    p.add_argument("--name", default="fileserver01")
    p.add_argument("--push", default=None,
                   help="IP:PORT of a listener to push unsolicited answers to")
    p.add_argument("--burst", type=int, default=4,
                   help="distinct names per push burst")
    p.add_argument("--interval", type=float, default=1.0,
                   help="seconds between bursts")
    args = p.parse_args()
    if args.push:
        push(args)
    else:
        serve(args)


if __name__ == "__main__":
    main()
