"""3단계: 가짜 망에서 파일 전송 시나리오 (명세서 1장 이야기 1~5).

실행: .\\.venv\\Scripts\\python.exe -m unittest discover -s tests -t .
"""
import os
import unittest

from chatocol.core.header import MsgType, Reason
from chatocol.core.sender import ACCEPT_TIMEOUT, MAX_RETRIES
from chatocol.storage.memory import MemoryStore
from tests.sim import Sim, cut_after, drop_nth, random_loss

CONTENT = os.urandom(5000)  # 1400B 조각 4개 (마지막 800B)


class Story1Normal(unittest.TestCase):
    def test_file_arrives_intact(self):
        s = Sim(CONTENT).run()
        self.assertTrue(s.a.ok, s.a)
        self.assertTrue(s.b.ok, s.b)
        self.assertEqual(s.store_b.saved, {"report.txt": CONTENT})
        self.assertEqual(s.b.saved_name, "report.txt")
        self.assertEqual(s.sent(MsgType.DATA), 4)
        self.assertEqual(len(s.asks), 1)

    def test_empty_file(self):
        s = Sim(b"").run()
        self.assertTrue(s.a.ok and s.b.ok)
        self.assertEqual(s.store_b.saved, {"report.txt": b""})
        self.assertEqual(s.sent(MsgType.DATA), 0)

    def test_exact_multiple_of_chunk(self):
        s = Sim(b"x" * 2800).run()
        self.assertTrue(s.a.ok and s.b.ok)
        self.assertEqual(s.sent(MsgType.DATA), 2)

    def test_small_max_payload_uses_smaller_chunks(self):
        """조각 크기 = min(1400, max_payload - 14 - 16) 를 OFFER로 알린다."""
        s = Sim(CONTENT, a_max=530, b_max=530).run()  # 조각 500B -> 10개
        self.assertTrue(s.a.ok and s.b.ok)
        self.assertEqual(s.sent(MsgType.DATA), 10)
        self.assertEqual(s.store_b.saved["report.txt"], CONTENT)


class Story2Loss(unittest.TestCase):
    def test_data_lost(self):
        s = Sim(CONTENT, drop=drop_nth(MsgType.DATA, seq=1)).run()
        self.assertTrue(s.a.ok and s.b.ok)
        self.assertEqual(s.sent(MsgType.DATA, seq=1), 2)

    def test_ack_lost_chunk_not_written_twice(self):
        s = Sim(CONTENT, drop=drop_nth(MsgType.ACK, seq=2)).run()
        self.assertTrue(s.a.ok and s.b.ok)
        self.assertEqual(s.store_b.saved["report.txt"], CONTENT)
        self.assertEqual(s.store_b.writes, 4)  # 다시 온 조각 2는 쓰지 않음

    def test_offer_lost(self):
        s = Sim(CONTENT, drop=drop_nth(MsgType.OFFER)).run()
        self.assertTrue(s.a.ok and s.b.ok)
        self.assertEqual(len(s.asks), 1)

    def test_accept_lost_user_asked_once(self):
        s = Sim(CONTENT, drop=drop_nth(MsgType.ACCEPT)).run()
        self.assertTrue(s.a.ok and s.b.ok)
        self.assertEqual(len(s.asks), 1)  # 다시 온 OFFER로 또 묻지 않는다
        self.assertGreaterEqual(s.sent(MsgType.ACCEPT), 2)

    def test_reject_lost_resent(self):
        s = Sim(CONTENT, user="reject", drop=drop_nth(MsgType.REJECT)).run()
        self.assertFalse(s.a.ok)
        self.assertEqual(s.a.reason, Reason.USER)
        self.assertEqual(len(s.asks), 1)

    def test_end_ack_lost_sender_still_succeeds(self):
        """v0.1의 빈틈: END_ACK가 사라지면 파일은 받았는데 A만 실패했다."""
        s = Sim(CONTENT, drop=drop_nth(MsgType.END_ACK)).run()
        self.assertTrue(s.b.ok)
        self.assertTrue(s.a.ok, s.a)
        self.assertEqual(s.sent(MsgType.END_ACK), 2)

    def test_end_lost(self):
        s = Sim(CONTENT, drop=drop_nth(MsgType.END)).run()
        self.assertTrue(s.a.ok and s.b.ok)

    def test_random_loss_never_corrupts(self):
        """10% 손실에서도: A가 성공이면 B에 똑같은 파일이 있고, .part가 남지 않는다."""
        for seed in range(40):
            with self.subTest(seed=seed):
                s = Sim(CONTENT, drop=random_loss(0.1, seed)).run()
                if s.a_results and s.a.ok:
                    self.assertEqual(s.store_b.saved, {"report.txt": CONTENT})
                for f in s.b_results:
                    if f.ok:
                        self.assertEqual(s.store_b.saved[f.saved_name], CONTENT)
                self.assertEqual(s.store_b.parts, {})


class Story3Reject(unittest.TestCase):
    def test_user_rejects(self):
        s = Sim(CONTENT, user="reject").run()
        self.assertFalse(s.a.ok)
        self.assertEqual(s.a.reason, Reason.USER)
        self.assertFalse(s.b.ok)
        self.assertEqual(s.store_b.saved, {})

    def test_user_never_answers(self):
        s = Sim(CONTENT, user=None).run()
        self.assertFalse(s.a.ok)
        self.assertFalse(s.b.ok)
        self.assertGreaterEqual(s.now, ACCEPT_TIMEOUT)
        self.assertEqual(s.store_b.parts, {})

    def test_dangerous_name_rejected(self):
        s = Sim(CONTENT, name="CON.txt").run()
        self.assertEqual(s.a.reason, Reason.BAD_NAME)
        self.assertEqual(s.asks, [])

    def test_path_in_name_stripped(self):
        s = Sim(CONTENT, name="..\\..\\Windows\\evil.txt").run()
        self.assertTrue(s.a.ok and s.b.ok)
        self.assertEqual(list(s.store_b.saved), ["evil.txt"])

    def test_chunk_too_big_for_receiver(self):
        s = Sim(CONTENT, a_max=1500, b_max=1000).run()
        self.assertEqual(s.a.reason, Reason.BAD_OFFER)

    def test_disk_full_on_open(self):
        import errno

        store = MemoryStore()
        store.open_error = OSError(errno.ENOSPC, "No space left on device")
        s = Sim(CONTENT, store_b=store).run()
        self.assertEqual(s.a.reason, Reason.NO_SPACE)


class Story4Disconnect(unittest.TestCase):
    def test_receiver_disappears(self):
        s = Sim(CONTENT, drop=cut_after(MsgType.DATA, seq=2)).run()
        self.assertFalse(s.a.ok)
        self.assertEqual(s.sent(MsgType.DATA, seq=2), 1 + MAX_RETRIES)
        self.assertFalse(s.b.ok)  # 10초 무응답으로 정리
        self.assertEqual(s.store_b.parts, {})
        self.assertEqual(s.store_b.saved, {})

    def test_disk_full_while_writing(self):
        import errno

        store = MemoryStore()
        s = Sim(CONTENT, store_b=store)
        store.write_error = OSError(errno.ENOSPC, "No space left on device")
        s.run()
        self.assertEqual(s.a.reason, Reason.NO_SPACE)  # B가 CANCEL로 알림
        self.assertEqual(s.store_b.parts, {})


class Story5Corrupted(unittest.TestCase):
    def test_hash_mismatch(self):
        def flip_last_byte_of_data(payload, h):
            if h and h.msg_type is MsgType.DATA and h.seq == 1:
                return payload[:-1] + bytes([payload[-1] ^ 0xFF])
            return payload

        s = Sim(CONTENT, mutate=flip_last_byte_of_data).run()
        self.assertFalse(s.a.ok)
        self.assertEqual(s.a.reason, Reason.HASH_MISMATCH)
        self.assertEqual(s.b.reason, Reason.HASH_MISMATCH)
        self.assertEqual(s.store_b.saved, {})
        self.assertEqual(s.store_b.parts, {})


class NameCollision(unittest.TestCase):
    def test_existing_name_gets_number(self):
        store = MemoryStore()
        store.saved["report.txt"] = b"old"
        s = Sim(CONTENT, store_b=store).run()
        self.assertEqual(s.b.saved_name, "report(1).txt")
        self.assertEqual(store.saved["report.txt"], b"old")


if __name__ == "__main__":
    unittest.main()
