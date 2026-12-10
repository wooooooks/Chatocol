"""관찰창 해석기와 .pcap 저장 테스트."""
import hashlib
import struct
import tempfile
import unittest
from pathlib import Path

from chatocol.core.dissect import Dissector
from chatocol.core.header import Header, MsgType, Reason, encode
from chatocol.core.messages import Offer, encode_offer, encode_reason
from chatocol.storage.pcap import write_pcap

A = b"\xaa" * 6
B = b"\xbb" * 6


def eth(t, seq=0, body=b"", src=A, dst=B):
    raw = dst + src + b"\x88\xb5" + encode(Header(t, 0x1234, seq), body)
    return raw + b"\x00" * max(0, 60 - len(raw))


def offer(name="123.txt", size=3000):
    return eth(MsgType.OFFER, body=encode_offer(Offer(size, hashlib.sha256(b"").digest(), 1400, name)))


class DissectTest(unittest.TestCase):
    def test_offer_then_data_shows_total(self):
        d = Dissector()
        self.assertIn("123.txt", d.dissect(0, offer()).summary)
        self.assertEqual(d.dissect(0, eth(MsgType.DATA, 1, b"x" * 100)).summary, "파일 조각 2번 / 전체 3")

    def test_fields_point_at_the_right_bytes(self):
        f = Dissector().dissect(0, offer())
        at = {x.name: f.raw[x.start:x.start + x.length] for x in f.fields}
        self.assertEqual(at["받는 곳 (MAC)"], B)
        self.assertEqual(at["보낸 곳 (MAC)"], A)
        self.assertEqual(at["세션 ID"], b"\x00\x00\x12\x34")
        self.assertEqual(at["파일 이름"], b"123.txt")

    def test_fields_cover_whole_frame_without_overlap(self):
        for raw in (offer(), eth(MsgType.ACK), eth(MsgType.DATA, body=b"y" * 1400)):
            covered = []
            for x in Dissector().dissect(0, raw).fields:
                covered += range(x.start, x.start + x.length)
            self.assertEqual(covered, list(range(len(raw))))

    def test_same_frame_again_is_marked_resent(self):
        d = Dissector()
        self.assertFalse(d.dissect(0, eth(MsgType.DATA, 5, b"x")).resent)
        self.assertTrue(d.dissect(1, eth(MsgType.DATA, 5, b"x")).resent)
        self.assertFalse(d.dissect(2, eth(MsgType.ACK, 5, src=B, dst=A)).resent)

    def test_reject_is_a_problem(self):
        f = Dissector().dissect(0, eth(MsgType.REJECT, body=encode_reason(Reason.USER)))
        self.assertTrue(f.problem)
        self.assertIn("거절", f.summary)

    def test_unknown_payload_does_not_crash(self):
        f = Dissector().dissect(0, B + A + b"\x88\xb5" + b"CHATOCOL-STEP0|0|1".ljust(46, b"\x00"))
        self.assertEqual(f.kind, "?")
        self.assertTrue(f.problem)


class PcapTest(unittest.TestCase):
    def test_file_layout(self):
        raw = eth(MsgType.ACK)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.pcap"
            self.assertEqual(write_pcap(str(path), [(12.5, raw)]), 1)
            data = path.read_bytes()
        magic, major, minor, _, _, _, link = struct.unpack_from("<IHHiIII", data)
        self.assertEqual((magic, major, minor, link), (0xA1B2C3D4, 2, 4, 1))
        self.assertEqual(struct.unpack_from("<IIII", data, 24), (12, 500_000, len(raw), len(raw)))
        self.assertEqual(data[40:], raw)


if __name__ == "__main__":
    unittest.main()
