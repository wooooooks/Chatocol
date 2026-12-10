"""잠금 층(명세서 9장)을 씌운 전송 시나리오."""
import os
import unittest

from chatocol.core.actions import AskUser, Log, Send
from chatocol.core.crypto import Handshake, Identity
from chatocol.core.header import Header, MsgType, Reason, decode, encode
from chatocol.core.messages import encode_reason
from chatocol.core.secure import MAX_PENDING
from tests.sim import A, B, SID, Sim, cut_after, drop_nth, random_loss

CONTENT = os.urandom(5000)


def secure(content=CONTENT, **kw):
    return Sim(content, secure=True, **kw)


def key_init(sid, who=None):
    return encode(Header(MsgType.KEY_INIT, sid), Handshake(who or Identity.generate(), sid).init_body)


def sends(actions):
    return [decode(a.payload) for a in actions if isinstance(a, Send)]


class Normal(unittest.TestCase):
    def test_file_arrives_intact(self):
        s = secure().run()
        self.assertTrue(s.a.ok and s.b.ok, (s.a_results, s.b_results))
        self.assertEqual(s.store_b.saved, {"report.txt": CONTENT})

    def test_empty_file(self):
        s = secure(b"").run()
        self.assertTrue(s.a.ok and s.b.ok)

    def test_large_file_through_the_window(self):
        content = os.urandom(1400 * 300 + 5)
        s = secure(content).run()
        self.assertTrue(s.a.ok and s.b.ok)
        self.assertEqual(s.store_b.saved["report.txt"], content)

    def test_nothing_readable_on_the_wire(self):
        content = b"TOP-SECRET-CONTENT " * 200
        wire = []

        def spy(payload, h):
            wire.append(payload)
            return payload

        s = secure(content, name="secret-name.txt", mutate=spy).run()
        self.assertTrue(s.a.ok)
        everything = b"".join(wire)
        self.assertNotIn(b"TOP-SECRET", everything)
        self.assertNotIn(b"secret-name", everything)
        for payload in wire:
            h, _ = decode(payload)
            self.assertEqual(h.encrypted, h.msg_type not in (MsgType.KEY_INIT, MsgType.KEY_RESP))


class Trust(unittest.TestCase):
    def test_first_meeting_both_see_same_numbers(self):
        s = secure().run()
        self.assertEqual(len(s.trust_asks), 1)
        self.assertEqual(s.trust_asks[0].safety, s.asks[0].safety)
        self.assertFalse(s.trust_asks[0].key_changed)
        self.assertEqual(s.peers_a.keys, {B: s.id_b.public})
        self.assertEqual(s.peers_b.keys, {A: s.id_a.public})
        self.assertTrue(any(s.asks[0].safety[0] in line for line in s.logs))  # B는 먼저 보여 줌

    def test_known_peer_is_not_asked_again(self):
        s = secure()
        s.peers_a.trust(B, s.id_b.public)
        s.peers_b.trust(A, s.id_a.public)
        s.run()
        self.assertTrue(s.a.ok)
        self.assertEqual(s.trust_asks, [])
        self.assertEqual(s.asks[0].safety, ())

    def test_changed_key_is_flagged(self):
        s = secure(trust=False)
        s.peers_a.trust(B, b"\x01" * 32)
        s.run()
        self.assertTrue(s.trust_asks[0].key_changed)
        self.assertFalse(s.a.ok)
        self.assertEqual(s.peers_a.keys, {B: b"\x01" * 32})  # 거절하면 덮어쓰지 않음
        self.assertEqual(s.asks, [])  # 파일 이름조차 보내지 않음

    def test_receiver_rejecting_does_not_trust(self):
        s = secure(user="reject").run()
        self.assertEqual(s.a.reason, Reason.USER)
        self.assertEqual(s.peers_b.keys, {})


class Loss(unittest.TestCase):
    def test_oldest_chunk_of_a_full_window_can_be_resent(self):
        content = os.urandom(1400 * 300)
        s = secure(content, drop=drop_nth(MsgType.DATA, seq=100)).run()
        self.assertTrue(s.a.ok and s.b.ok, (s.a_results, s.b_results))
        self.assertEqual(s.store_b.saved["report.txt"], content)

    def test_each_message_lost_once(self):
        for t in (MsgType.KEY_INIT, MsgType.KEY_RESP, MsgType.OFFER, MsgType.ACCEPT,
                  MsgType.DATA, MsgType.ACK, MsgType.END, MsgType.END_ACK):
            with self.subTest(t.name):
                s = secure(drop=drop_nth(t)).run()
                self.assertTrue(s.a.ok and s.b.ok, (s.a_results, s.b_results))
                self.assertEqual(s.store_b.saved, {"report.txt": CONTENT})

    def test_reject_lost(self):
        s = secure(user="reject", drop=drop_nth(MsgType.REJECT)).run()
        self.assertEqual(s.a.reason, Reason.USER)

    def test_random_loss_never_corrupts(self):
        for seed in range(30):
            with self.subTest(seed=seed):
                s = secure(drop=random_loss(0.1, seed)).run()
                if s.a_results and s.a.ok:
                    self.assertEqual(s.store_b.saved, {"report.txt": CONTENT})
                self.assertEqual(s.store_b.parts, {})

    def test_no_answer_to_key_init(self):
        s = secure(drop=cut_after(MsgType.KEY_INIT)).run()
        self.assertFalse(s.a.ok)
        self.assertIn("응답 없음", s.a.detail)
        self.assertLess(s.now, 11)


class Attacks(unittest.TestCase):
    def test_tampered_chunk_is_dropped_and_resent(self):
        seen = []

        def flip_once(payload, h):
            if h and h.msg_type is MsgType.DATA and h.seq == 1 and not seen:
                seen.append(1)
                return payload[:-1] + bytes([payload[-1] ^ 1])
            return payload

        s = secure(mutate=flip_once).run()
        self.assertTrue(s.a.ok and s.b.ok)
        self.assertEqual(s.store_b.saved["report.txt"], CONTENT)

    def test_forged_plaintext_cancel_is_ignored(self):
        s = secure()
        forged = encode(Header(MsgType.CANCEL, SID), encode_reason(Reason.USER))

        def inject(payload, h):
            if h and h.msg_type is MsgType.DATA and h.seq == 0:
                s.net.attach(b"\xee" * 6).send(B, forged)
                self.assertEqual(s.sender.handle_frame(B, forged, s.now)[0].__class__, Log)
                self.assertEqual(s.receiver.handle_frame(A, forged, s.now)[0].__class__, Log)
            return payload

        s.net.mutate = inject
        s.run()
        self.assertTrue(s.a.ok and s.b.ok)

    def test_forged_busy_does_not_stop_the_handshake(self):
        s = secure()
        s.sender.start(0.0)
        forged = encode(Header(MsgType.REJECT, SID), encode_reason(Reason.BUSY))
        self.assertEqual(s.sender.handle_frame(B, forged, 0.1), [])
        self.assertIsNone(s.sender.result)

    def test_flood_of_key_init_keeps_only_a_few(self):
        s = secure()
        for i in range(50):
            s.receiver.handle_frame(A, key_init(i), 0.0)
        self.assertEqual(len(s.receiver._sessions), MAX_PENDING)
        s.receiver.handle_timeout(66.0)
        self.assertEqual(s.receiver._sessions, {})

    def test_repeated_key_init_gets_the_same_answer(self):
        s = secure()
        frame = key_init(9)
        first = sends(s.receiver.handle_frame(A, frame, 0.0))
        self.assertEqual(sends(s.receiver.handle_frame(A, frame, 1.0)), first)

    def test_keys_are_dropped_after_the_session_is_forgotten(self):
        s = secure().run()
        s.receiver.handle_timeout(s.now + 11)
        self.assertEqual(s.receiver._sessions, {})

    def test_replayed_recording_asks_nothing(self):
        wire = []

        def record(payload, h):
            wire.append((payload, h))
            return payload

        s = secure(mutate=record).run()
        s.receiver.handle_timeout(s.now + 11)
        asked = []
        for payload, h in wire:
            if h.msg_type not in (MsgType.KEY_RESP, MsgType.ACCEPT, MsgType.ACK, MsgType.END_ACK):
                asked += [a for a in s.receiver.handle_frame(A, payload, s.now + 12) if isinstance(a, AskUser)]
        self.assertEqual(asked, [])


class Busy(unittest.TestCase):
    def test_second_sender_is_told_busy(self):
        s = secure()
        first = s.sender.start(0.0)[0]
        resp = s.receiver.handle_frame(A, first.payload, 0.0)[0]
        s.sender.handle_frame(B, resp.payload, 0.1)
        offer = [a for a in s.sender.answer_trust(True, 0.2) if isinstance(a, Send)][0]
        s.receiver.handle_frame(A, offer.payload, 0.3)
        self.assertIsNotNone(s.receiver.active)
        reply = sends(s.receiver.handle_frame(bytes([0xCC]) * 6, key_init(2), 0.4))
        self.assertEqual(reply[0][0].msg_type, MsgType.REJECT)
        self.assertFalse(reply[0][0].encrypted)
        self.assertEqual(s.receiver.active.session_id, SID)


class FileChanged(unittest.TestCase):
    def test_file_modified_during_transfer_aborts(self):
        s = secure(drop=drop_nth(MsgType.DATA, seq=0))

        def change(payload, h):
            if h and h.msg_type is MsgType.DATA and h.seq == 1:
                s.store_a.files["src"] = os.urandom(len(CONTENT))
            return payload

        s.net.mutate = change
        s.run()
        self.assertFalse(s.a.ok)
        self.assertIn("파일이 바뀜", s.a.detail)
        self.assertEqual(s.store_b.saved, {})
        self.assertEqual(s.store_b.parts, {})


class StorageErrors(unittest.TestCase):
    """저장소 오류가 나도 프로그램이 죽지 않고 양쪽이 결과를 안다."""

    def fail(self, *args):
        raise PermissionError("파일이 잠겨 있음")

    def test_saving_fails_at_the_end(self):
        s = secure()
        s.store_b.commit = self.fail
        s.run()
        self.assertFalse(s.a.ok)
        self.assertFalse(s.b.ok)
        self.assertIn("저장 실패", s.b.detail)
        self.assertEqual(s.store_b.parts, {})

    def test_saving_and_cleanup_both_fail(self):
        s = secure()
        s.store_b.commit = self.fail
        s.store_b.discard = self.fail
        s.run()
        self.assertFalse(s.a.ok)
        self.assertFalse(s.b.ok)

    def test_source_unreadable_while_sending(self):
        for first_bad in (0, 20):
            with self.subTest(first_bad=first_bad):
                s = secure(os.urandom(100_000))
                real = s.store_a.read_chunk

                def read(path, index, size):
                    if index >= first_bad:
                        raise OSError("USB가 뽑힘")
                    return real(path, index, size)

                s.store_a.read_chunk = read
                s.run()
                self.assertFalse(s.a.ok)
                self.assertIn("읽을 수 없음", s.a.detail)
                self.assertFalse(s.b.ok)  # CANCEL을 받음
                self.assertEqual(s.store_b.parts, {})

    def test_source_unreadable_on_resend(self):
        s = secure(drop=drop_nth(MsgType.DATA, seq=0))
        real = s.store_a.read_chunk
        seen = set()

        def read(path, index, size):
            if index in seen:
                raise OSError("USB가 뽑힘")
            seen.add(index)
            return real(path, index, size)

        s.store_a.read_chunk = read
        s.run()
        self.assertFalse(s.a.ok)
        self.assertIn("읽을 수 없음", s.a.detail)


if __name__ == "__main__":
    unittest.main()
