"""상태 기계 단위 테스트: 망 없이 사건을 직접 넣어 규칙 하나씩 확인 (명세서 6장, 6-1장)."""
import hashlib
import unittest

from chatocol.core.actions import AskUser, Finished, Log, Send
from chatocol.core.header import Header, MsgType, Reason, decode, encode
from chatocol.core.messages import Offer, decode_reason, encode_offer, encode_reason
from chatocol.core.receiver import Phase, Receiver
from chatocol.core.sender import Sender, SenderState
from chatocol.storage.memory import MemoryStore

A = b"\xaa" * 6
B = b"\xbb" * 6
OTHER = b"\xcc" * 6
SID = 77
CONTENT = b"a" * 1400 + b"b" * 600


def frame(t, sid=SID, seq=0, body=b""):
    return encode(Header(t, sid, seq), body)


def offer_frame(sid=SID, name="f.txt", content=CONTENT, chunk=1400):
    o = Offer(len(content), hashlib.sha256(content).digest(), chunk, name)
    return frame(MsgType.OFFER, sid, body=encode_offer(o))


def sent(actions):
    """Send 할 일만 골라 (종류, 순번, 이유) 목록으로."""
    out = []
    for a in actions:
        if isinstance(a, Send):
            h, body = decode(a.payload)
            out.append((h.msg_type, h.seq, decode_reason(body) if body[:1] and len(body) == 1 else None))
    return out


class SenderRules(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore({"p": CONTENT})
        self.s = Sender(self.store, "p", "f.txt", B, SID, 1500)
        self.s.start(0.0)

    def accept(self):
        return self.s.handle_frame(B, frame(MsgType.ACCEPT), 0.1)

    def test_offer_resent_every_second_until_30s(self):
        resent = [sent(self.s.handle_timeout(t)) for t in (1.0, 2.0, 3.0)]
        self.assertEqual(resent, [[(MsgType.OFFER, 0, None)]] * 3)
        result = self.s.handle_timeout(30.0)
        self.assertIsInstance(result[0], Finished)
        self.assertFalse(result[0].ok)

    def test_other_session_ignored(self):
        self.assertEqual(self.s.handle_frame(B, frame(MsgType.ACCEPT, sid=SID + 1), 0.1), [])
        self.assertIs(self.s.state, SenderState.OFFERING)

    def test_late_old_ack_ignored(self):
        self.accept()
        self.s.handle_frame(B, frame(MsgType.ACK, seq=0), 0.2)  # 조각 1 전송 중
        self.assertEqual(self.s.handle_frame(B, frame(MsgType.ACK, seq=0), 0.3), [])  # 늦게 온 ACK 0
        self.assertEqual(sent(self.s.handle_timeout(0.7)), [(MsgType.DATA, 1, None)])

    def test_duplicate_accept_while_sending_ignored(self):
        self.accept()
        self.assertEqual(self.s.handle_frame(B, frame(MsgType.ACCEPT), 0.2), [])

    def test_gives_up_after_max_retries(self):
        self.accept()
        t = 0.1
        for _ in range(5):
            t += 0.5
            self.assertEqual(sent(self.s.handle_timeout(t)), [(MsgType.DATA, 0, None), (MsgType.DATA, 1, None)])
        result = self.s.handle_timeout(t + 0.5)
        self.assertFalse(result[0].ok)

    def windowed(self, chunks=10, window=3):
        s = Sender(MemoryStore({"p": b"x" * 1400 * chunks}), "p", "f.txt", B, SID, 1500, window=window)
        s.start(0.0)
        return s, s.handle_frame(B, frame(MsgType.ACCEPT), 0.1)

    def data_seqs(self, actions):
        return [seq for t, seq, _ in sent(actions) if t is MsgType.DATA]

    def test_window_sends_several_without_waiting(self):
        s, first = self.windowed()
        self.assertEqual(self.data_seqs(first), [0, 1, 2])
        self.assertEqual(self.data_seqs(s.handle_frame(B, frame(MsgType.ACK, seq=0), 0.2)), [3])

    def test_later_ack_confirms_earlier_chunks(self):
        s, _ = self.windowed()  # ACK 0, 1이 사라지고 ACK 2만 도착
        self.assertEqual(self.data_seqs(s.handle_frame(B, frame(MsgType.ACK, seq=2), 0.2)), [3, 4, 5])
        self.assertEqual(s.acked_chunks, 3)

    def test_ack_for_unsent_chunk_ignored(self):
        s, _ = self.windowed()
        self.assertEqual(s.handle_frame(B, frame(MsgType.ACK, seq=3), 0.2), [])
        self.assertEqual(s.acked_chunks, 0)

    def test_timeout_resends_all_unacked(self):
        s, _ = self.windowed()
        s.handle_frame(B, frame(MsgType.ACK, seq=0), 0.2)
        self.assertEqual(self.data_seqs(s.handle_timeout(0.7)), [1, 2, 3])

    def test_ack_resets_retry_count(self):
        self.accept()
        for t in (0.6, 1.1, 1.6, 2.1):  # 조각 0을 4번 재전송
            self.s.handle_timeout(t)
        self.s.handle_frame(B, frame(MsgType.ACK, seq=0), 2.2)
        for t in (2.7, 3.2, 3.7, 4.2, 4.7):  # 조각 1도 5번까지는 재전송
            self.assertEqual(sent(self.s.handle_timeout(t)), [(MsgType.DATA, 1, None)])

    def test_cancel_sends_cancel_and_finishes(self):
        self.accept()
        actions = self.s.cancel(0.2)
        self.assertEqual(sent(actions), [(MsgType.CANCEL, 0, Reason.USER)])
        self.assertIs(self.s.state, SenderState.DONE)
        self.assertEqual(self.s.handle_timeout(5.0), [])

    def test_peer_cancel(self):
        self.accept()
        result = self.s.handle_frame(B, frame(MsgType.CANCEL, body=encode_reason(Reason.NO_SPACE)), 0.2)
        self.assertEqual(result[0].reason, Reason.NO_SPACE)

    def test_garbage_frame_logged_not_answered(self):
        actions = self.s.handle_frame(B, b"\x20" + b"\x00" * 13, 0.1)
        self.assertEqual(len(actions), 1)
        self.assertIsInstance(actions[0], Log)


class ReceiverRules(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore()
        self.r = Receiver(self.store, 1500)

    def offer(self, now=0.0, **kw):
        return self.r.handle_frame(A, offer_frame(**kw), now)

    def test_offer_asks_user(self):
        actions = self.offer()
        self.assertEqual(actions, [AskUser(SID, A, "f.txt", len(CONTENT))])

    def test_duplicate_offer_while_asking_ignored(self):
        self.offer()
        self.assertEqual(self.offer(now=1.0), [])

    def test_duplicate_offer_after_accept_resends_accept(self):
        self.offer()
        self.r.answer(SID, True, 1.0)
        self.assertEqual(sent(self.offer(now=1.1)), [(MsgType.ACCEPT, 0, None)])

    def test_other_session_offer_while_busy(self):
        self.offer()
        actions = self.r.handle_frame(OTHER, offer_frame(sid=SID + 1), 0.5)
        self.assertEqual(sent(actions), [(MsgType.REJECT, 0, Reason.BUSY)])
        self.assertEqual(actions[0].dst, OTHER)
        self.assertEqual(self.r.active.session_id, SID)  # 원래 전송은 그대로

    def test_rejected_session_remembered(self):
        self.offer()
        self.r.answer(SID, False, 1.0)
        self.assertEqual(sent(self.offer(now=2.0)), [(MsgType.REJECT, 0, Reason.USER)])

    def test_remembered_session_does_not_block_new_session(self):
        self.offer()
        self.r.answer(SID, False, 1.0)
        self.assertIsInstance(self.r.handle_frame(OTHER, offer_frame(sid=SID + 1), 2.0)[0], AskUser)

    def test_finished_session_answers_end_again(self):
        self.offer()
        self.r.answer(SID, True, 1.0)
        self.r.handle_frame(A, frame(MsgType.DATA, seq=0, body=CONTENT[:1400]), 1.1)
        self.r.handle_frame(A, frame(MsgType.DATA, seq=1, body=CONTENT[1400:]), 1.2)
        first = self.r.handle_frame(A, frame(MsgType.END, seq=2), 1.3)
        self.assertTrue(first[-1].ok)
        again = self.r.handle_frame(A, frame(MsgType.END, seq=2), 1.8)
        self.assertEqual(sent(again), [(MsgType.END_ACK, 0, Reason.OK)])
        self.assertEqual(self.offer(now=2.0), [])  # 끝난 세션의 늦은 OFFER로 다시 묻지 않음
        self.assertEqual(len(self.store.saved), 1)  # 한 번만 저장
        self.r.handle_timeout(1.3 + 10.0)
        self.assertEqual(self.r.handle_frame(A, frame(MsgType.END, seq=2), 11.4), [])  # 10초 뒤엔 잊음

    def test_data_bigger_than_chunk_dropped(self):
        self.offer()
        self.r.answer(SID, True, 1.0)
        actions = self.r.handle_frame(A, frame(MsgType.DATA, seq=0, body=b"x" * 1401), 1.1)
        self.assertIsInstance(actions[0], Log)
        self.assertEqual(self.store.writes, 0)

    def test_future_chunk_ignored(self):
        self.offer()
        self.r.answer(SID, True, 1.0)
        self.assertEqual(self.r.handle_frame(A, frame(MsgType.DATA, seq=1, body=b"b"), 1.1), [])

    def test_end_with_wrong_count_fails(self):
        self.offer()
        self.r.answer(SID, True, 1.0)
        self.r.handle_frame(A, frame(MsgType.DATA, seq=0, body=CONTENT[:1400]), 1.1)
        actions = self.r.handle_frame(A, frame(MsgType.END, seq=1), 1.2)
        self.assertEqual(sent(actions), [(MsgType.END_ACK, 0, Reason.OTHER)])
        self.assertEqual(self.store.parts, {})

    def test_frames_before_accept_ignored(self):
        self.offer()
        self.assertEqual(self.r.handle_frame(A, frame(MsgType.DATA, seq=0, body=b"a"), 0.5), [])
        self.assertIs(self.r.active.phase, Phase.ASKING)

    def test_answer_after_timeout_ignored(self):
        self.offer()
        self.r.handle_timeout(30.0)
        self.assertEqual(self.r.answer(SID, True, 31.0), [])
        self.assertEqual(self.store.parts, {})

    def test_cancel_cleans_up_without_reply(self):
        self.offer()
        self.r.answer(SID, True, 1.0)
        actions = self.r.handle_frame(A, frame(MsgType.CANCEL, body=encode_reason(Reason.USER)), 1.1)
        self.assertEqual(sent(actions), [])
        self.assertFalse(actions[0].ok)
        self.assertEqual(self.store.parts, {})
        self.assertIsNone(self.r.active)

    def test_unknown_session_frames_ignored(self):
        self.assertEqual(self.r.handle_frame(A, frame(MsgType.DATA, sid=5, body=b"x"), 0.0), [])
        self.assertEqual(self.r.handle_frame(A, frame(MsgType.END, sid=5), 0.0), [])

    def test_bad_offer_body_rejected(self):
        actions = self.r.handle_frame(A, frame(MsgType.OFFER, body=b"short"), 0.0)
        self.assertEqual(sent(actions), [(MsgType.REJECT, 0, Reason.BAD_OFFER)])

    def test_next_timeout(self):
        self.assertIsNone(self.r.next_timeout())
        self.offer(now=2.0)
        self.assertEqual(self.r.next_timeout(), 32.0)
        self.r.answer(SID, True, 3.0)
        self.assertEqual(self.r.next_timeout(), 13.0)

    def test_user_cancel_while_receiving(self):
        self.offer()
        self.r.answer(SID, True, 1.0)
        self.r.handle_frame(A, frame(MsgType.DATA, seq=0, body=CONTENT[:1400]), 1.1)
        actions = self.r.cancel(1.2)
        self.assertEqual(sent(actions), [(MsgType.CANCEL, 0, Reason.USER)])
        self.assertFalse(actions[-1].ok)
        self.assertEqual(self.store.parts, {})
        self.assertIsNone(self.r.active)

    def test_user_cancel_while_asking_is_reject(self):
        self.offer()
        self.assertEqual(sent(self.r.cancel(0.5)), [(MsgType.REJECT, 0, Reason.USER)])

    def test_cancel_when_idle_does_nothing(self):
        self.assertEqual(self.r.cancel(0.0), [])

    def test_hash_computed_while_receiving(self):
        """END에서 .part를 다시 읽지 않는다 (큰 파일에서 A가 포기하지 않게)."""
        self.offer()
        self.r.answer(SID, True, 1.0)
        self.r.handle_frame(A, frame(MsgType.DATA, seq=0, body=CONTENT[:1400]), 1.1)
        self.r.handle_frame(A, frame(MsgType.DATA, seq=0, body=b"x" * 1400), 1.15)  # 중복은 해시에 안 섞임
        self.r.handle_frame(A, frame(MsgType.DATA, seq=1, body=CONTENT[1400:]), 1.2)
        self.assertFalse(hasattr(self.store, "part_sha256"))
        self.assertTrue(self.r.handle_frame(A, frame(MsgType.END, seq=2), 1.3)[-1].ok)


if __name__ == "__main__":
    unittest.main()
