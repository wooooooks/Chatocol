"""암호화(명세서 9장) 테스트."""
import unittest

from chatocol.core.crypto import (
    CryptoError, Handshake, Identity, NonceReuse, fingerprint, respond, safety_lines,
)
from chatocol.core.dissect import Dissector
from chatocol.core.header import Header, MsgType, decode, encode
from chatocol.core.sender import WINDOW

SID = 0x1234ABCD


def connect(a=None, b=None, sid=SID):
    a, b = a or Identity.generate(), b or Identity.generate()
    hand = Handshake(a, sid)
    resp, seen_a, chan_b = respond(b, sid, hand.init_body)
    seen_b, chan_a = hand.finish(resp)
    assert (seen_a, seen_b) == (a.public, b.public)
    return chan_a, chan_b


def flip(data: bytes, i: int) -> bytes:
    return data[:i] + bytes([data[i] ^ 1]) + data[i + 1:]


class HandshakeTest(unittest.TestCase):
    def test_both_directions_work(self):
        a, b = connect()
        self.assertEqual(b.open(a.seal(Header(MsgType.DATA, SID, 3), b"hello"))[1], b"hello")
        self.assertEqual(a.open(b.seal(Header(MsgType.ACK, SID, 3)))[1], b"")

    def test_any_changed_byte_in_key_init_is_rejected(self):
        body = Handshake(Identity.generate(), SID).init_body
        for i in (0, 31, 32, 63, 64, 127):
            with self.assertRaises(CryptoError, msg=i):
                respond(Identity.generate(), SID, flip(body, i))

    def test_changed_key_resp_is_rejected(self):
        hand = Handshake(Identity.generate(), SID)
        resp = respond(Identity.generate(), SID, hand.init_body)[0]
        for i in (0, 32, 64, 127):
            with self.assertRaises(CryptoError, msg=i):
                hand.finish(flip(resp, i))

    def test_wrong_length_or_session_is_rejected(self):
        body = Handshake(Identity.generate(), SID).init_body
        with self.assertRaises(CryptoError):
            respond(Identity.generate(), SID, body[:-1])
        with self.assertRaises(CryptoError):
            respond(Identity.generate(), SID + 1, body)

    def test_resp_for_another_handshake_is_rejected(self):
        me = Identity.generate()
        first, second = Handshake(me, SID), Handshake(me, SID)
        resp = respond(Identity.generate(), SID, first.init_body)[0]
        with self.assertRaises(CryptoError):
            second.finish(resp)

    def test_attacker_re_signing_the_ephemeral_key_cannot_connect(self):
        # 중간자가 A의 임시 키에 자기 신원을 붙여 B에게 보내도 양쪽 키가 어긋난다
        hand = Handshake(Identity.generate(), SID)
        mallory = Identity.generate()
        keys = mallory.public + hand.init_body[32:64]
        forged = keys + mallory.sign(b"chatocol-v1 init" + SID.to_bytes(4, "big") + keys)
        resp, _, chan_b = respond(Identity.generate(), SID, forged)
        with self.assertRaises(CryptoError):
            hand.finish(resp)  # B의 서명은 A가 보낸 것과 다른 KEY_INIT에 대한 것


class ChannelTest(unittest.TestCase):
    def test_content_is_not_visible(self):
        a, _ = connect()
        frame = a.seal(Header(MsgType.DATA, SID, 0), b"secret file content" * 10)
        self.assertNotIn(b"secret", frame)
        self.assertEqual(len(frame), 14 + 190 + 16)

    def test_any_changed_byte_is_rejected(self):
        a, b = connect()
        frame = a.seal(Header(MsgType.DATA, SID, 7), b"payload")
        for i in range(len(frame)):
            if i == 3:
                continue  # 예약 바이트도 인증 대상이라 아래에서 따로 확인
            with self.assertRaises(Exception, msg=i):
                b.open(flip(frame, i))
        with self.assertRaises(CryptoError):
            b.open(flip(frame, 3))

    def test_ethernet_padding_is_ignored(self):
        a, b = connect()
        frame = a.seal(Header(MsgType.ACK, SID, 1))
        self.assertEqual(b.open(frame + bytes(16))[0].seq, 1)

    def test_plaintext_is_rejected(self):
        _, b = connect()
        with self.assertRaises(CryptoError):
            b.open(encode(Header(MsgType.CANCEL, SID), b"\x01"))

    def test_own_frame_reflected_back_is_rejected(self):
        a, _ = connect()
        with self.assertRaises(CryptoError):
            a.open(a.seal(Header(MsgType.CANCEL, SID), b"\x01"))

    def test_frame_from_an_older_session_is_rejected(self):
        who = Identity.generate(), Identity.generate()
        old_a, _ = connect(*who)
        _, new_b = connect(*who)
        with self.assertRaises(CryptoError):
            new_b.open(old_a.seal(Header(MsgType.DATA, SID, 0), b"x"))

    def test_resend_of_same_content_is_identical(self):
        a, _ = connect()
        header = Header(MsgType.DATA, SID, 0)
        self.assertEqual(a.seal(header, b"same"), a.seal(header, b"same"))

    def test_changed_content_with_same_number_is_refused(self):
        a, _ = connect()
        a.seal(Header(MsgType.DATA, SID, 0), b"before")
        with self.assertRaises(NonceReuse):
            a.seal(Header(MsgType.DATA, SID, 0), b"after!")

    def test_very_old_chunk_cannot_be_sealed_again(self):
        a, _ = connect()
        for i in range(600):
            a.seal(Header(MsgType.DATA, SID, i), b"x")
        a.seal(Header(MsgType.DATA, SID, 600 - WINDOW), b"x")  # 창 안의 재전송은 된다
        with self.assertRaises(NonceReuse):
            a.seal(Header(MsgType.DATA, SID, 0), b"x")

    def test_same_number_different_type_uses_different_nonce(self):
        a, b = connect()
        offer = a.seal(Header(MsgType.OFFER, SID, 0), bytes(20))
        data = a.seal(Header(MsgType.DATA, SID, 0), bytes(20))
        self.assertNotEqual(offer[14:], data[14:])
        self.assertEqual(b.open(offer)[1], b.open(data)[1])


class FingerprintTest(unittest.TestCase):
    def test_both_sides_see_the_same_lines(self):
        a, b = Identity.generate(), Identity.generate()
        self.assertEqual(safety_lines(a.public, b.public), safety_lines(b.public, a.public))
        self.assertRegex(fingerprint(a.public), r"^([0-9A-F]{4} ){5}[0-9A-F]{4}$")

    def test_identity_can_be_restored(self):
        a = Identity.generate()
        self.assertEqual(Identity(a.private_bytes()).public, a.public)


class ViewerTest(unittest.TestCase):
    def test_viewer_shows_handshake_and_locked_frames(self):
        hand = Handshake(Identity.generate(), SID)
        eth = b"\xbb" * 6 + b"\xaa" * 6 + b"\x88\xb5"
        shown = Dissector().dissect(0, eth + encode(Header(MsgType.KEY_INIT, SID), hand.init_body))
        self.assertIn("열쇠", shown.summary)
        a, _ = connect()
        locked = Dissector().dissect(0, eth + a.seal(Header(MsgType.OFFER, SID), b"secret.txt"))
        self.assertIn("잠긴", locked.summary)
        self.assertFalse(locked.problem)
        self.assertEqual(decode(locked.raw[14:])[0].encrypted, True)


if __name__ == "__main__":
    unittest.main()
