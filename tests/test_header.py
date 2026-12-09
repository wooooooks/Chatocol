"""헤더 변환기 테스트 (명세서 3장 해석 규칙).

실행: .\\.venv\\Scripts\\python.exe -m unittest discover -s tests -t .
"""
import unittest

from chatocol.core.header import (
    HEADER_LEN,
    MAX_U32,
    VERSION,
    DiscardFrame,
    Header,
    MsgType,
    decode,
    encode,
)

ETHERNET_MIN_PAYLOAD = 46


def raw(version=0x10, msg_type=0x04, flags=0, reserved=0, sid=1, seq=0, length=0, data=b""):
    """규칙을 어긴 프레임도 만들 수 있게 손으로 바이트를 조립한다."""
    return (
        bytes([version, msg_type, flags, reserved])
        + sid.to_bytes(4, "big")
        + seq.to_bytes(4, "big")
        + length.to_bytes(2, "big")
        + data
    )


class Layout(unittest.TestCase):
    """명세서 3장의 오프셋과 바이트가 정확히 일치하는지."""

    def test_exact_bytes(self):
        frame = encode(Header(MsgType.DATA, session_id=0x11223344, seq=0x55667788), b"AB")
        self.assertEqual(frame, bytes.fromhex("10 04 00 00 11223344 55667788 0002 4142"))

    def test_header_is_14_bytes(self):
        self.assertEqual(HEADER_LEN, 14)
        self.assertEqual(len(encode(Header(MsgType.ACK, 1))), 14)

    def test_version_is_major1_minor0(self):
        self.assertEqual(VERSION, 0x10)

    def test_reserved_byte_always_zero(self):
        self.assertEqual(encode(Header(MsgType.ACK, 1))[3], 0)


class RoundTrip(unittest.TestCase):
    def test_every_message_type(self):
        for t in MsgType:
            with self.subTest(t=t):
                h = Header(t, session_id=0xDEADBEEF, seq=7)
                self.assertEqual(decode(encode(h, b"xyz")), (h, b"xyz"))

    def test_empty_data(self):
        h = Header(MsgType.ACCEPT, 5)
        self.assertEqual(decode(encode(h)), (h, b""))

    def test_extreme_values(self):
        h = Header(MsgType.DATA, session_id=MAX_U32, seq=MAX_U32, flags=0xFF)
        data = b"\x00" * 0xFFFF
        self.assertEqual(decode(encode(h, data)), (h, data))

    def test_accepts_bytearray_and_memoryview(self):
        frame = encode(Header(MsgType.ACK, 1, 2))
        self.assertEqual(decode(bytearray(frame))[0].seq, 2)
        self.assertEqual(decode(memoryview(frame))[0].seq, 2)


class Rule1Version(unittest.TestCase):
    def test_other_major_version_discarded(self):
        for v in (0x00, 0x0F, 0x20, 0xF0):
            with self.subTest(v=hex(v)), self.assertRaises(DiscardFrame):
                decode(raw(version=v))

    def test_higher_minor_version_accepted(self):
        h, _ = decode(raw(version=0x13))
        self.assertEqual(h.version, 0x13)

    def test_unknown_flag_bits_ignored(self):
        h, _ = decode(raw(flags=0xFE))
        self.assertFalse(h.encrypted)
        h, _ = decode(raw(flags=0x01))
        self.assertTrue(h.encrypted)


class Rule2UnknownType(unittest.TestCase):
    def test_unknown_types_discarded(self):
        for t in (0x00, 0x09, 0x0F, 0x10, 0x20, 0xFF):
            with self.subTest(t=hex(t)), self.assertRaises(DiscardFrame):
                decode(raw(msg_type=t))


class Rule3Reserved(unittest.TestCase):
    def test_reserved_value_ignored(self):
        h, data = decode(raw(reserved=0xAA, length=1, data=b"Z"))
        self.assertEqual((h.msg_type, data), (MsgType.DATA, b"Z"))


class Rule4Length(unittest.TestCase):
    def test_shorter_than_header_discarded(self):
        for n in (0, 1, 13):
            with self.subTest(n=n), self.assertRaises(DiscardFrame):
                decode(raw()[:n])

    def test_truncated_frame_discarded(self):
        with self.assertRaises(DiscardFrame):
            decode(raw(length=5, data=b"abcd"))

    def test_ethernet_padding_trimmed(self):
        """46B보다 짧은 프레임은 뒤에 0이 채워져 도착한다."""
        frame = encode(Header(MsgType.ACK, 9, 3))
        padded = frame + b"\x00" * (ETHERNET_MIN_PAYLOAD - len(frame))
        h, data = decode(padded)
        self.assertEqual((h.seq, data), (3, b""))

    def test_padding_after_data_trimmed(self):
        frame = encode(Header(MsgType.REJECT, 9), b"\x02") + b"\x00" * 31
        self.assertEqual(decode(frame)[1], b"\x02")


class EncodeRejectsBadValues(unittest.TestCase):
    def test_out_of_range(self):
        cases = {
            "세션 ID 음수": (Header(MsgType.ACK, -1), b""),
            "세션 ID 4B 초과": (Header(MsgType.ACK, MAX_U32 + 1), b""),
            "순번 4B 초과": (Header(MsgType.ACK, 1, MAX_U32 + 1), b""),
            "플래그 1B 초과": (Header(MsgType.ACK, 1, flags=0x100), b""),
            "버전 1B 초과": (Header(MsgType.ACK, 1, version=0x100), b""),
            "데이터 65535B 초과": (Header(MsgType.DATA, 1), b"\x00" * 0x10000),
            "모르는 종류": (Header(0x09, 1), b""),
        }
        for name, (h, data) in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                encode(h, data)


if __name__ == "__main__":
    unittest.main()
