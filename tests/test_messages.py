"""메시지 본문 변환기 테스트 (명세서 4장).

실행: .\\.venv\\Scripts\\python.exe -m unittest discover -s tests -t .
"""
import hashlib
import unittest

from chatocol.core.header import HEADER_LEN, MAX_U32, Reason
from chatocol.core.messages import (
    MAX_NAME_BYTES,
    OFFER_FIXED_LEN,
    BadOffer,
    Offer,
    decode_offer,
    decode_reason,
    encode_offer,
    encode_reason,
)

HASH = hashlib.sha256(b"hello").digest()
ETHERNET_MAX_PAYLOAD = 1500


def offer(**kw):
    base = dict(file_size=3000, sha256=HASH, chunk_size=1400, name="report.txt")
    base.update(kw)
    return Offer(**base)


def raw_offer(size=10, chunk=1400, name_len=None, name=b"a.txt", sha=HASH):
    name_len = len(name) if name_len is None else name_len
    return (
        size.to_bytes(8, "big") + sha + chunk.to_bytes(2, "big") + name_len.to_bytes(2, "big") + name
    )


class OfferLayout(unittest.TestCase):
    def test_exact_bytes(self):
        body = encode_offer(offer(file_size=0x0102, chunk_size=0x0578, name="ab"))
        expected = (
            bytes.fromhex("0000000000000102") + HASH + bytes.fromhex("0578 0002") + b"ab"
        )
        self.assertEqual(body, expected)

    def test_fixed_part_is_44_bytes(self):
        self.assertEqual(OFFER_FIXED_LEN, 44)

    def test_longest_offer_fits_ethernet(self):
        body = encode_offer(offer(name="a" * MAX_NAME_BYTES))
        self.assertLessEqual(HEADER_LEN + len(body), ETHERNET_MAX_PAYLOAD)


class OfferRoundTrip(unittest.TestCase):
    def test_korean_name(self):
        o = offer(name="보고서 최종.txt")
        self.assertEqual(decode_offer(encode_offer(o)), o)

    def test_empty_file(self):
        o = offer(file_size=0)
        self.assertEqual(decode_offer(encode_offer(o)), o)
        self.assertEqual(o.chunk_count, 0)

    def test_chunk_count(self):
        self.assertEqual(offer(file_size=1400).chunk_count, 1)
        self.assertEqual(offer(file_size=1401).chunk_count, 2)
        self.assertEqual(offer(file_size=1).chunk_count, 1)

    def test_trailing_bytes_ignored(self):
        """더 높은 부 버전이 덧붙인 필드일 수 있다."""
        o = offer()
        self.assertEqual(decode_offer(encode_offer(o) + b"\x99\x99"), o)

    def test_ethernet_padding_does_not_matter(self):
        o = offer(name="x")
        self.assertEqual(decode_offer(encode_offer(o) + b"\x00" * 10), o)


class OfferDecodeRejects(unittest.TestCase):
    def assertBad(self, data, reason):
        with self.assertRaises(BadOffer) as cm:
            decode_offer(data)
        self.assertEqual(cm.exception.reason, reason)

    def test_too_short(self):
        self.assertBad(raw_offer()[:43], Reason.BAD_OFFER)

    def test_name_length_zero(self):
        self.assertBad(raw_offer(name=b"", name_len=0), Reason.BAD_NAME)

    def test_name_length_over_255(self):
        self.assertBad(raw_offer(name=b"a" * 256), Reason.BAD_NAME)

    def test_name_truncated(self):
        self.assertBad(raw_offer(name=b"abc", name_len=10), Reason.BAD_OFFER)

    def test_invalid_utf8(self):
        self.assertBad(raw_offer(name=b"\xff\xfe.txt"), Reason.BAD_NAME)

    def test_chunk_size_zero(self):
        self.assertBad(raw_offer(chunk=0), Reason.BAD_OFFER)

    def test_too_many_chunks(self):
        """END 순번(전체 조각 수)이 4B를 넘으면 안 된다."""
        self.assertBad(raw_offer(size=MAX_U32 + 1, chunk=1), Reason.BAD_OFFER)
        decode_offer(raw_offer(size=MAX_U32, chunk=1))  # 경계값은 통과


class OfferEncodeRejects(unittest.TestCase):
    def test_bad_values(self):
        cases = {
            "해시 길이": offer(sha256=b"\x00" * 31),
            "조각 크기 0": offer(chunk_size=0),
            "조각 크기 2B 초과": offer(chunk_size=0x10000),
            "빈 이름": offer(name=""),
            "이름 255B 초과": offer(name="가" * 86),  # 3B * 86 = 258B
            "파일 크기 음수": offer(file_size=-1),
            "조각 수 초과": offer(file_size=MAX_U32 + 1, chunk_size=1),
        }
        for name, o in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                encode_offer(o)


class ReasonBody(unittest.TestCase):
    def test_round_trip(self):
        for r in Reason:
            with self.subTest(r=r):
                self.assertEqual(decode_reason(encode_reason(r)), r)

    def test_unknown_code_kept(self):
        self.assertEqual(decode_reason(b"\x7e"), 0x7E)

    def test_empty_is_other(self):
        self.assertEqual(decode_reason(b""), Reason.OTHER)


if __name__ == "__main__":
    unittest.main()
