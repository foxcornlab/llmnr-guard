<p align="center">
  <img src="assets/banner.svg" alt="llmnr-guard, LLMNR and NBT-NS poisoning watchdog">
</p>

LLMNR and NBT-NS are the fallback name resolution protocols Windows machines
use when DNS has no answer. That fallback is also one of the cheapest
credential capture moves on a Windows network: someone answers a name query
with their own address and waits for the authentication attempt that follows.
Responder and Inveigh live off this.

llmnr-guard watches the same traffic from the other side.

- **probe** asks for names that do not exist. On a healthy segment nothing
  answers, so any answer is a poisoner or a wildcard responder. Runs without
  privileges.
- **detect** listens on UDP 5355 and flags poison-shaped answer traffic. It
  never needs to know who owns which name.
- **capture** records every query and answer as JSONL, for lab work next to
  Responder or Inveigh.

One file, Python standard library only.

![python](https://img.shields.io/badge/python-3.9%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)
![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![tests](https://img.shields.io/badge/tests-31-brightgreen)

## What it flags

<p align="center">
  <img src="assets/heuristics.svg" alt="one source answering many names is the poison shape">
</p>

- **poison-shape** (HIGH): one source answers many distinct names inside a
  short window. A real host answers its own name and nothing else. A poisoner
  answers everything.
- **conflict** (MEDIUM): two different hosts answer the same name. Sometimes
  that is just a naming accident, but it deserves a look.
- **mismatch** (MEDIUM): the answer claims a name lives at an address the
  answering host does not own.
- **long-ttl** (LOW): answer TTL above the ceiling, 120 seconds by default.

All three thresholds are flags, not constants: `--window`,
`--distinct-threshold`, `--max-ttl`.

## Install

```sh
git clone https://github.com/foxcornlab/llmnr-guard
```

Nothing else to install. Python 3.9 or newer, no third-party packages.

## Usage

The lab first. Start the shipped responder on loopback, then probe it. The
responder answers every query and claims 10.0.0.99, which is poison behavior
on a small scale:

```sh
$ python3 tests/fake_responder.py --port 55355 --claim 10.0.0.99 &
$ python3 llmnr_guard.py probe --group 127.0.0.1 --port 55355 --count 5 --wait 2
llmnr-guard 0.1.0 probe
target: udp 127.0.0.1:55355, 5 random-name queries, wait 2.0s
[INFO] responder 127.0.0.1 claimed 10.0.0.99 (rtt 0.2ms, name hejjsceggdkq)
[INFO] responder 127.0.0.1 claimed 10.0.0.99 (rtt 0.2ms, name reb130fzfnjz)
[INFO] responder 127.0.0.1 claimed 10.0.0.99 (rtt 0.2ms, name 1l1c020c4mj8)
[INFO] responder 127.0.0.1 claimed 10.0.0.99 (rtt 0.3ms, name 5vbl4s80ao8z)
[INFO] responder 127.0.0.1 claimed 10.0.0.99 (rtt 0.3ms, name qc5jlwujpdcg)
[HIGH] llmnr exposure: 1 host(s) answered random-name queries
[INFO] verdict: a host that answers a name nobody owns is a poisoner or wildcard responder; check what 127.0.0.1 is
[INFO] summary: queries=5 answers=5 responders=1
```

The same command against a real segment where LLMNR is switched off looks
like this, and exits 0:

```sh
$ python3 llmnr_guard.py probe
llmnr-guard 0.1.0 probe
target: udp 224.0.0.252:5355, 5 random-name queries, wait 2.5s
[INFO] no responder answered: LLMNR/NBT-NS looks disabled or filtered on this segment
[INFO] summary: queries=5 answers=0 responders=0
```

Watch a segment continuously with detect. UDP 5355 needs root or
CAP_NET_BIND_SERVICE, or point `--port` at a high port in a lab:

```sh
sudo python3 llmnr_guard.py detect --nbt-ns
```

Here is detect on loopback against a burst of pushed answers, the shape a
poisoner produces:

```sh
$ python3 llmnr_guard.py detect --bind-ip 127.0.0.1 --port 55357 --distinct-threshold 4 --max-seconds 3
llmnr-guard 0.1.0 detect
listening udp/127.0.0.1:55357 (group 224.0.0.252)
[INFO] a llmnr 0zyettqw4lol (A) -> 10.0.0.99 from 127.0.0.1 ttl 300
[MEDIUM] mismatch: claims 0zyettqw4lol is at 10.0.0.99 but the answer came from 127.0.0.1
[LOW] long-ttl: 0zyettqw4lol answered with ttl 300s (ceiling 120s)
[INFO] a llmnr zg19z2xis4q2 (A) -> 10.0.0.99 from 127.0.0.1 ttl 300
[LOW] long-ttl: zg19z2xis4q2 answered with ttl 300s (ceiling 120s)
[INFO] a llmnr e8d21kag8mx9 (A) -> 10.0.0.99 from 127.0.0.1 ttl 300
[LOW] long-ttl: e8d21kag8mx9 answered with ttl 300s (ceiling 120s)
[INFO] a llmnr hfsct6mm675q (A) -> 10.0.0.99 from 127.0.0.1 ttl 300
[HIGH] poison-shape: answered 4 distinct names within a 10s window (threshold 4). A legitimate host answers only its own name.
[LOW] long-ttl: hfsct6mm675q answered with ttl 300s (ceiling 120s)
[INFO] summary: detect queries=0 answers=4 alerts=6 malformed=0 (ran 3.0s)
```

Every mode takes `--json` for machine-readable output. `detect` and
`capture` take `--out file.jsonl` to keep the full record, one event per
line, raw packet bytes included.

## The lab responder

`tests/fake_responder.py` answers LLMNR queries on a port you pick, and
`--push IP:PORT` fires unsolicited answer bursts that look exactly like
poisoning, which is how the detect tests and the samples above were made.
It is a test fixture, not an attack tool.

## Exit codes

- 0: no findings
- 1: findings (probe: something answered, detect: alerts raised)
- 2: usage or operational error, one clear line on stderr. Bad flags, a bind
  failure, a busy port. Malformed packets on the wire are counted and
  skipped, they never stop the listener.

## Honest limits

- The heuristics flag shapes, not guilt. A conflict alert can be a printer
  that copied another printer's name. Check the host before you escalate.
- probe tells you that a host answers too much, not who it is. Resolve that
  IP yourself.
- IPv4 only for now. LLMNR also runs on IPv6 ff02::1:3 and NBT-NS datagram
  mode (port 138) exists, both out of scope here.
- Tested on Linux. probe should work on macOS, detect needs privileges there
  as well.

## Scope

Authorized testing only. Use against systems you own or are permitted to
test.

## Layout

```
llmnr_guard.py            the tool, one file
tests/                    31 tests, python3 -m unittest discover -s tests
tests/fake_responder.py   lab responder and poison-shape generator
assets/                   banner and diagrams, hand-written SVG
demo/                     animated demo plus the script that built it
```
