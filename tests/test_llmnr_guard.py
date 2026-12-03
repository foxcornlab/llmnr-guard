"""Tests for llmnr-guard.

Run from the repo root:  python3 -m unittest discover -s tests -v

Unit tests cover the wire parsers, the detector heuristics and malformed
input. Integration tests run the real CLI on loopback against
tests/fake_responder.py, including the observed failure modes (bad args,
privileged bind, poison-shaped traffic).
"""

import json
import os
import random
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import llmnr_guard as lg  # noqa: E402

TOOL = os.path.join(ROOT, "llmnr_guard.py")
FAKE = os.path.join(ROOT, "tests", "fake_responder.py")
PY = sys.executable


def free_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def run_cli(argv, timeout=25):
    return subprocess.run([PY, TOOL] + argv, capture_output=True,
                          text=True, timeout=timeout, cwd=ROOT)


def ev(kind="answer", name="web01", qtype=1, source="10.0.0.9", claimed=None,
       ttl=120, ts=1000.0, proto="llmnr"):
    return {"kind": kind, "proto": proto, "name": name, "qtype": qtype,
            "source": source,
            "claimed": [source] if claimed is None else claimed,
            "ttl": ttl, "ts": ts}


class LlmnrWireTests(unittest.TestCase):
    def test_query_roundtrip(self):
        qid, pkt = lg.build_llmnr_query("printer02")
        pkt = lg.parse_llmnr(pkt)
        self.assertIsNotNone(pkt)
        self.assertFalse(pkt["is_response"])
        self.assertEqual(pkt["qid"], qid)
        self.assertEqual(pkt["questions"][0]["name"], "printer02")
        self.assertEqual(pkt["questions"][0]["qtype"], 1)

    def test_answer_parse_a_record(self):
        qid, _ = lg.build_llmnr_query("web01")
        pkt = lg.parse_llmnr(lg.build_llmnr_answer(qid, "web01", 1, "10.0.0.23",
                                                   ttl=87))
        self.assertIsNotNone(pkt)
        self.assertTrue(pkt["is_response"])
        self.assertEqual(pkt["answers"][0]["claimed"], ["10.0.0.23"])
        self.assertEqual(pkt["answers"][0]["ttl"], 87)

    def test_answer_parse_aaaa(self):
        qid, _ = lg.build_llmnr_query("web01")
        pkt = lg.parse_llmnr(lg.build_llmnr_answer(qid, "web01", 28,
                                                   "fe80::1", ttl=10))
        self.assertEqual(pkt["answers"][0]["claimed"], ["fe80::1"])

    def test_events_query_vs_answer(self):
        qid, pkt = lg.build_llmnr_query("web01")
        evs = lg.events_from_packet(lg.parse_llmnr(pkt), "10.0.0.5", 1.0)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["kind"], "query")
        ans = lg.build_llmnr_answer(qid, "web01", 1, "10.0.0.23")
        evs = lg.events_from_packet(lg.parse_llmnr(ans), "10.0.0.23", 2.0)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["kind"], "answer")
        self.assertEqual(evs[0]["claimed"], ["10.0.0.23"])

    def test_truncation_never_raises(self):
        _, pkt = lg.build_llmnr_query("web01")
        ans = lg.build_llmnr_answer(7, "web01", 1, "10.0.0.23")
        for blob in (pkt, ans):
            for i in range(len(blob)):
                self.assertIsNone(lg.parse_llmnr(blob[:i]))

    def test_fuzz_never_raises(self):
        rng = random.Random(1234)
        for _ in range(400):
            blob = bytes(rng.randrange(256)
                         for _ in range(rng.randrange(0, 48)))
            parsed = lg.parse_llmnr(blob)
            if parsed is not None:
                lg.events_from_packet(parsed, "1.2.3.4", 0.0)

    def test_compression_pointer_rejected(self):
        pkt = bytearray(lg.build_llmnr_query("web01")[1])
        pkt[12] = 0xC0  # pointer where a label length belongs
        self.assertIsNone(lg.parse_llmnr(bytes(pkt)))

    def test_huge_counts_rejected(self):
        pkt = struct.pack("!6H", 1, 0, 0xFFFF, 0, 0, 0) + b"\x00" * 8
        self.assertIsNone(lg.parse_llmnr(pkt))


class NbtWireTests(unittest.TestCase):
    def test_name_roundtrip(self):
        enc = lg.encode_netbios_name("FILESERVER01", suffix=0x20)
        self.assertEqual(len(enc), 32)
        self.assertEqual(lg.decode_netbios_name(enc), "FILESERVER01<20>")

    def test_query_roundtrip(self):
        qid, pkt = lg.build_nbt_query("FILESERVER01")
        pkt = lg.parse_nbt(pkt)
        self.assertIsNotNone(pkt)
        self.assertFalse(pkt["is_response"])
        self.assertEqual(pkt["questions"][0]["name"], "FILESERVER01<20>")
        self.assertEqual(pkt["questions"][0]["qtype"], 0x20)

    def test_answer_parse_nb_record(self):
        qid, _ = lg.build_nbt_query("FILESERVER01")
        pkt = lg.parse_nbt(FAKE_MOD.build_nbt_answer(qid, "FILESERVER01<20>",
                                                     "10.0.0.23"))
        self.assertIsNotNone(pkt)
        self.assertTrue(pkt["is_response"])
        self.assertEqual(pkt["answers"][0]["claimed"], ["10.0.0.23"])

    def test_truncation_never_raises(self):
        _, pkt = lg.build_nbt_query("FILESERVER01")
        for i in range(len(pkt)):
            self.assertIsNone(lg.parse_nbt(pkt[:i]))

    def test_fuzz_never_raises(self):
        rng = random.Random(99)
        for _ in range(400):
            blob = bytes(rng.randrange(256)
                         for _ in range(rng.randrange(0, 48)))
            parsed = lg.parse_nbt(blob)
            if parsed is not None:
                lg.events_from_packet(parsed, "1.2.3.4", 0.0)

    def test_bad_encoding_rejected(self):
        pkt = bytearray(lg.build_nbt_query("FILESERVER01")[1])
        pkt[13] = ord("Z")  # Z is outside the A..P alphabet
        self.assertIsNone(lg.parse_nbt(bytes(pkt)))


FAKE_MOD = None  # set in setUpModule


def setUpModule():
    global FAKE_MOD
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import fake_responder
    FAKE_MOD = fake_responder


class DetectorTests(unittest.TestCase):
    def make(self, **kw):
        return lg.Detector(window=kw.pop("window", 10.0), **kw)

    def test_poison_shape_fires_and_dedups(self):
        det = self.make(distinct_threshold=3)
        alerts = []
        for i, ts in enumerate((1000.0, 1000.5, 1001.0, 1001.5)):
            alerts += det.feed(ev(name="host%02d" % i, source="10.0.0.9",
                                  ts=ts))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "poison-shape")
        self.assertEqual(alerts[0]["severity"], "HIGH")
        self.assertEqual(det.feed(ev(name="host09", source="10.0.0.9",
                                     ts=1002.0)), [])

    def test_poison_shape_realerts_after_window(self):
        det = self.make(distinct_threshold=3, window=10.0)
        for i in range(3):
            det.feed(ev(name="a%02d" % i, source="10.0.0.9", ts=1000.0 + i))
        self.assertEqual(det.feed(ev(name="z9", source="10.0.0.9",
                                     ts=1101.0)), [])
        got = []
        for i in range(3):
            got += det.feed(ev(name="b%02d" % i, source="10.0.0.9",
                               ts=1101.5 + i))
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["type"], "poison-shape")

    def test_healthy_traffic_is_quiet(self):
        det = self.make(distinct_threshold=5)
        alerts = []
        for i in range(6):
            alerts += det.feed(ev(name="srv%02d" % i,
                                  source="10.0.0.%d" % (10 + i),
                                  ts=1000.0 + i))
        self.assertEqual(alerts, [])

    def test_conflict_alert(self):
        det = self.make()
        self.assertEqual(det.feed(ev(name="web01", source="10.0.0.23",
                                     ts=1000.0)), [])
        alerts = det.feed(ev(name="web01", source="10.0.0.99", ts=1001.0))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "conflict")
        self.assertEqual(alerts[0]["severity"], "MEDIUM")
        self.assertIn("10.0.0.23", alerts[0]["detail"])

    def test_mismatch_alert(self):
        det = self.make()
        alerts = det.feed(ev(name="web01", source="10.0.0.9",
                             claimed=["10.0.0.77"], ts=1000.0))
        self.assertEqual([a["type"] for a in alerts], ["mismatch"])
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_long_ttl_alert(self):
        det = self.make(max_ttl=120)
        alerts = det.feed(ev(name="web01", source="10.0.0.9", ttl=400,
                             ts=1000.0))
        self.assertEqual([a["type"] for a in alerts], ["long-ttl"])
        self.assertEqual(alerts[0]["severity"], "LOW")

    def test_queries_only_never_alerts(self):
        det = self.make(distinct_threshold=2)
        for i in range(5):
            self.assertEqual(det.feed(ev(kind="query", name="h%02d" % i,
                                         source="10.0.0.%d" % i,
                                         ts=1000.0 + i)), [])


class ProbeCliTests(unittest.TestCase):
    def test_probe_finds_responder(self):
        port = free_udp_port()
        resp = subprocess.Popen(
            [PY, FAKE, "--port", str(port), "--claim", "10.0.0.99"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=ROOT)
        try:
            time.sleep(0.6)
            r = run_cli(["probe", "--group", "127.0.0.1", "--port", str(port),
                         "--count", "3", "--wait", "1.5", "--json"])
        finally:
            resp.kill()
            resp.wait()
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        data = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertTrue(data["finding"])
        self.assertEqual(len(data["responders"]), 1)
        self.assertEqual(data["responders"][0]["ip"], "127.0.0.1")
        self.assertIn("10.0.0.99", data["responders"][0]["claimed"])
        self.assertIn("[HIGH] llmnr exposure", r.stdout)

    def test_probe_clean_segment_exits_zero(self):
        port = free_udp_port()
        r = run_cli(["probe", "--group", "127.0.0.1", "--port", str(port),
                     "--count", "2", "--wait", "0.5", "--json"])
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertFalse(data["finding"])
        self.assertEqual(data["responders"], [])

    def test_bad_count_is_usage_error(self):
        r = run_cli(["probe", "--count", "0"])
        self.assertEqual(r.returncode, 2)
        self.assertTrue(r.stderr.startswith("error:"))
        self.assertNotIn("Traceback", r.stderr)

    def test_bad_wait_is_usage_error(self):
        r = run_cli(["probe", "--wait", "500"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("--wait", r.stderr)

    def test_bad_name_is_usage_error(self):
        r = run_cli(["probe", "--name", "x" * 80])
        self.assertEqual(r.returncode, 2)
        self.assertIn("invalid --name", r.stderr)

    def test_no_subcommand_is_usage_error(self):
        r = run_cli([])
        self.assertEqual(r.returncode, 2)


def _can_bind_unprivileged(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


class DetectCliTests(unittest.TestCase):
    def test_bind_5355_unprivileged_is_clean_error(self):
        if os.name != "posix":
            self.skipTest("posix only")
        if os.geteuid() == 0:
            self.skipTest("running as root, 5355 binds fine")
        if _can_bind_unprivileged(5355):
            self.skipTest("this host allows unprivileged binds below 1024")
        r = run_cli(["detect", "--max-seconds", "1"])
        self.assertEqual(r.returncode, 2)
        self.assertTrue(r.stderr.startswith("error:"))
        self.assertIn("root or CAP_NET_BIND_SERVICE", r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_detect_flags_pusher(self):
        port = free_udp_port()
        det = subprocess.Popen(
            [PY, TOOL, "detect", "--bind-ip", "127.0.0.1",
             "--port", str(port), "--distinct-threshold", "3",
             "--window", "2", "--max-seconds", "4", "--json"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            cwd=ROOT)
        time.sleep(0.8)
        pusher = subprocess.Popen(
            [PY, FAKE, "--push", "127.0.0.1:%d" % port, "--burst", "4",
             "--interval", "0.5", "--claim", "10.0.0.99", "--ttl", "300"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=ROOT)
        try:
            out, err = det.communicate(timeout=20)
        finally:
            if det.poll() is None:
                det.kill()
                det.wait()
            pusher.kill()
            pusher.wait()
        self.assertEqual(det.returncode, 1, err)
        self.assertNotIn("Traceback", out + err)
        self.assertIn("[HIGH] poison-shape", out)
        self.assertIn("[MEDIUM] mismatch", out)
        self.assertIn("[LOW] long-ttl", out)
        data = json.loads(out.strip().splitlines()[-1])
        self.assertTrue(data["finding"])
        self.assertGreaterEqual(data["alerts"], 3)

    def test_detect_quiet_on_light_traffic(self):
        port = free_udp_port()
        det = subprocess.Popen(
            [PY, TOOL, "detect", "--bind-ip", "127.0.0.1",
             "--port", str(port), "--distinct-threshold", "5",
             "--max-seconds", "3", "--json"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            cwd=ROOT)
        time.sleep(0.8)
        pusher = subprocess.Popen(
            [PY, FAKE, "--push", "127.0.0.1:%d" % port, "--burst", "2",
             "--interval", "10", "--claim", "127.0.0.1"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=ROOT)
        try:
            out, err = det.communicate(timeout=20)
        finally:
            if det.poll() is None:
                det.kill()
                det.wait()
            pusher.kill()
            pusher.wait()
        self.assertEqual(det.returncode, 0, err)
        data = json.loads(out.strip().splitlines()[-1])
        self.assertFalse(data["finding"])
        self.assertEqual(data["alerts"], 0)

    def test_capture_records_jsonl(self):
        port = free_udp_port()
        fd, path = tempfile.mkstemp(suffix=".jsonl")
        os.close(fd)
        os.unlink(path)
        cap = subprocess.Popen(
            [PY, TOOL, "capture", "--bind-ip", "127.0.0.1",
             "--port", str(port), "--max-seconds", "2.5", "--out", path],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            cwd=ROOT)
        time.sleep(0.8)
        qid, qpkt = lg.build_llmnr_query("web01")
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(qpkt, ("127.0.0.1", port))
        time.sleep(0.2)
        s.sendto(lg.build_llmnr_answer(qid, "web01", 1, "10.0.0.23"),
                 ("127.0.0.1", port))
        s.close()
        try:
            out, err = cap.communicate(timeout=20)
        finally:
            if cap.poll() is None:
                cap.kill()
        self.assertEqual(cap.returncode, 0, err)
        with open(path, encoding="utf-8") as fh:
            records = [json.loads(line) for line in fh if line.strip()]
        kinds = {r["kind"] for r in records}
        self.assertIn("query", kinds)
        self.assertIn("answer", kinds)
        ans = [r for r in records if r["kind"] == "answer"][0]
        self.assertEqual(ans["claimed"], ["10.0.0.23"])
        self.assertIn("raw_hex", ans)
        self.assertIn("[INFO] q llmnr web01 (A) from 127.0.0.1", out)
        os.unlink(path)


if __name__ == "__main__":
    unittest.main()
