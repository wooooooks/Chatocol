import unittest

from chatocol.core import discovery
from chatocol.core.header import MsgType
from chatocol.ui import packets
from chatocol.ui.packets import PacketLog

ME, YOU = b"\xaa" * 6, b"\xbb" * 6


def frame(src, dst, sid=1):
    return dst + src + b"\x88\xb5" + discovery.hello(sid)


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

    def test_old_frames_are_dropped(self):
        self.log.start()
        old, packets.MAX_FRAMES = packets.MAX_FRAMES, 3
        self.addCleanup(setattr, packets, "MAX_FRAMES", old)
        self.add(*[frame(ME, YOU, i) for i in range(5)])
        self.assertEqual(self.log.count(), 3)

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
