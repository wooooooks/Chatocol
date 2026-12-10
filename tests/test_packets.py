import unittest

from chatocol.core import discovery
from chatocol.core.header import FLAG_ENCRYPTED, Header, MsgType, encode
from chatocol.ui import packets
from chatocol.ui.packets import PacketLog

ME, YOU = b"\xaa" * 6, b"\xbb" * 6


def frame(src, dst, sid=1):
    return dst + src + b"\x88\xb5" + discovery.hello(sid)


def message(kind, seq=0, reply=False, body=b"x" * 20):
    src, dst = (YOU, ME) if reply else (ME, YOU)
    return dst + src + b"\x88\xb5" + encode(Header(kind, 5, seq, FLAG_ENCRYPTED), body)


class FakeCapture:
    mac = ME

    def __init__(self):
        self.waiting = []
        self.closed = False

    def poll(self):
        out, self.waiting = self.waiting, []
        return out

    def close(self):
        self.closed = True


class PacketLogTest(unittest.TestCase):
    def setUp(self):
        self.capture = FakeCapture()
        self.saved = []
        self.log = PacketLog(lambda: self.capture, lambda path, frames: self.saved.extend(frames) or len(frames))

    def add(self, *raws):
        self.capture.waiting += [(1000.0, raw) for raw in raws]
        self.log.pump()

    def test_nothing_is_captured_before_start(self):
        self.add(frame(ME, YOU))
        self.assertEqual(self.log.count(), 0)

    def test_rows_show_direction_and_only_new_ones(self):
        self.assertEqual(self.log.start(), "")
        self.add(frame(ME, YOU, 1), frame(YOU, ME, 2))
        first = self.log.rows(0, False)
        self.assertEqual([r["mine"] for r in first["rows"]], [True, False])
        self.assertEqual(self.log.rows(first["last"], False)["rows"], [])
        self.add(frame(ME, YOU, 3))
        self.assertEqual([r["n"] for r in self.log.rows(first["last"], False)["rows"]], [3])

    def test_same_frame_again_is_marked_resent(self):
        self.log.start()
        end = bytearray(frame(ME, YOU))
        end[15] = MsgType.END  # 14B 이더넷 다음 두 번째 바이트가 메시지 종류
        self.add(bytes(end), bytes(end))
        data = self.log.rows(0, False)
        self.assertEqual(data["resent"], 1)
        self.assertEqual(data["rows"][1]["mark"], "resent")

    def test_repeated_hello_is_not_resent(self):
        self.log.start()
        self.add(frame(ME, YOU), frame(ME, YOU))
        self.assertEqual(self.log.rows(0, False)["resent"], 0)

    def test_hello_can_be_hidden(self):
        self.log.start()
        end = bytearray(frame(ME, YOU))
        end[15] = MsgType.END
        self.add(frame(ME, YOU), bytes(end))
        self.assertEqual([r["kind"] for r in self.log.rows(0, False, True)["rows"]], ["END"])

    def test_detail_has_bytes_and_fields(self):
        self.log.start()
        self.add(frame(ME, YOU))
        detail = self.log.detail(1)
        self.assertEqual(bytes.fromhex(detail["hex"]), frame(ME, YOU))
        self.assertEqual(detail["fields"][0]["start"], 0)
        self.assertIsNone(self.log.detail(99))

    def test_pause_drops_and_clear_keeps_numbering(self):
        self.log.start()
        self.assertFalse(self.log.toggle())
        self.add(frame(ME, YOU, 1))
        self.assertEqual(self.log.count(), 0)
        self.log.toggle()
        self.add(frame(ME, YOU, 2))
        self.log.clear()
        self.add(frame(ME, YOU, 3))
        self.assertEqual([r["n"] for r in self.log.rows(0, False)["rows"]], [2])

    def keep_only(self, **limits):
        old = dict(packets.KEEP)
        packets.KEEP.update(limits)
        self.addCleanup(packets.KEEP.update, old)

    def test_old_frames_are_dropped(self):
        self.keep_only(hello=3)
        self.log.start()
        self.add(*[frame(ME, YOU, i) for i in range(5)])
        self.assertEqual(self.log.count(), 3)

    def test_chunks_and_hellos_do_not_push_out_the_conversation(self):
        self.keep_only(hello=2, bulk=2)
        self.log.start()
        self.add(message(MsgType.OFFER))
        self.add(*[message(MsgType.DATA, seq=i) for i in range(10)])
        self.add(*[frame(ME, YOU, i) for i in range(10)])
        self.assertEqual([r["kind"] for r in self.log.rows(0, False)["rows"]],
                         ["OFFER", "DATA", "DATA", "HELLO", "HELLO"])

    def test_strange_frames_do_not_push_out_the_conversation(self):
        self.keep_only(junk=2)
        self.log.start()
        self.add(message(MsgType.OFFER))
        self.add(*[YOU + ME + b"\x88\xb5" + b"N" * 46 for _ in range(10)])
        self.assertEqual([r["kind"] for r in self.log.rows(0, False)["rows"]], ["OFFER", "?", "?"])

    def test_flow_collects_one_session_and_groups_chunks(self):
        self.log.start()
        self.add(message(MsgType.KEY_INIT), message(MsgType.KEY_RESP, reply=True),
                 message(MsgType.OFFER), message(MsgType.OFFER), frame(ME, YOU, 99),
                 message(MsgType.ACCEPT, reply=True),
                 message(MsgType.DATA, seq=0), message(MsgType.DATA, seq=1),
                 message(MsgType.ACK, seq=1, reply=True), message(MsgType.DATA, seq=2),
                 message(MsgType.END, seq=3))
        flow = self.log.flow(1)
        self.assertEqual([s["kind"] for s in flow["steps"]],
                         ["KEY_INIT", "KEY_RESP", "OFFER", "ACCEPT", "DATA", "END"])
        offer, chunks = flow["steps"][2], flow["steps"][4]
        self.assertEqual(offer["count"], 2)
        self.assertEqual((chunks["data"], chunks["acks"], chunks["mine"]), (3, 1, True))
        self.assertEqual(flow["peer"], YOU.hex())
        self.assertIsNone(self.log.flow(999))

    def test_transfer_stats(self):
        self.log.start()
        for when, seq in ((10.0, 0), (10.5, 1), (11.0, 1), (12.0, 2)):  # 1번을 한 번 다시 보냄
            self.capture.waiting.append((when, message(MsgType.DATA, seq=seq, body=bytes(1016))))
        self.log.pump()
        stats = self.log.flow(1)["stats"]
        self.assertEqual((stats["chunks"], stats["resent"], stats["resent_percent"]), (3, 1, 25.0))
        self.assertEqual((stats["bytes"], stats["seconds"], stats["speed"]), (3000, 2.0, 1500))

    def test_save_and_close(self):
        self.log.start()
        self.add(frame(ME, YOU))
        self.assertEqual(self.log.save("x.pcap"), 1)
        self.assertEqual(self.saved, [(1000.0, frame(ME, YOU))])
        self.log.close()
        self.assertTrue(self.capture.closed)

    def test_start_failure_returns_reason(self):
        def broken():
            raise RuntimeError("Npcap 없음")

        self.assertEqual(PacketLog(broken, None).start(), "Npcap 없음")


if __name__ == "__main__":
    unittest.main()
