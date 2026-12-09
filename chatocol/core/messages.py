"""메시지 본문 변환기 (명세서 4장).

- OFFER: 파일 크기(8B) + SHA-256(32B) + 조각 크기(2B) + 이름 길이(2B) + 이름(UTF-8)
- REJECT, END_ACK, CANCEL: 이유·결과 코드(1B)

파일 이름의 **보안 검사**(경로 제거, 예약 이름 등, 6장 규칙 4)는 여기서 하지 않는다.
여기서는 UTF-8과 길이만 확인한다. 조각 크기가 내 max_payload에 맞는지도
운반 계층을 아는 쪽(상태 기계)에서 확인한다.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

from .header import MAX_U32, Reason

SHA256_LEN = 32
MAX_NAME_BYTES = 255
MAX_CHUNK_SIZE = 0xFFFF
MAX_FILE_SIZE = 0xFFFF_FFFF_FFFF_FFFF

_OFFER_FIXED = struct.Struct(">Q32sHH")
OFFER_FIXED_LEN = _OFFER_FIXED.size  # 44
assert OFFER_FIXED_LEN == 44


class BadOffer(Exception):
    """잘못된 OFFER. 받는 쪽은 reason을 담아 REJECT를 보낸다.

    이름 문제는 Reason.BAD_NAME(0x05), 나머지는 Reason.BAD_OFFER(0x06).
    """

    def __init__(self, reason: Reason, detail: str) -> None:
        super().__init__(f"{reason.name}: {detail}")
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class Offer:
    file_size: int
    sha256: bytes
    chunk_size: int
    name: str

    @property
    def chunk_count(self) -> int:
        """전체 조각 수 (END의 순번). 빈 파일이면 0."""
        return -(-self.file_size // self.chunk_size)


def encode_offer(offer: Offer) -> bytes:
    """OFFER 본문을 만든다. 값이 규칙에 맞지 않으면 ValueError."""
    if not 0 <= offer.file_size <= MAX_FILE_SIZE:
        raise ValueError(f"파일 크기 범위 초과: {offer.file_size}")
    if len(offer.sha256) != SHA256_LEN:
        raise ValueError(f"해시는 {SHA256_LEN}B여야 함: {len(offer.sha256)}B")
    if not 1 <= offer.chunk_size <= MAX_CHUNK_SIZE:
        raise ValueError(f"조각 크기 범위 초과: {offer.chunk_size}")
    if offer.chunk_count > MAX_U32:  # END 순번(전체 조각 수)이 4B에 들어가야 함
        raise ValueError(f"조각 수가 순번 범위를 넘음: {offer.chunk_count}")
    name = offer.name.encode("utf-8")
    if not 1 <= len(name) <= MAX_NAME_BYTES:
        raise ValueError(f"이름은 UTF-8로 1~{MAX_NAME_BYTES}B여야 함: {len(name)}B")
    return _OFFER_FIXED.pack(offer.file_size, offer.sha256, offer.chunk_size, len(name)) + name


def decode_offer(data: bytes) -> Offer:
    """OFFER 본문을 해석한다. 잘못되면 BadOffer.

    이름 뒤에 남는 바이트는 무시한다 (더 높은 부 버전이 덧붙인 필드일 수 있음).
    """
    data = bytes(data)
    if len(data) < OFFER_FIXED_LEN:
        raise BadOffer(Reason.BAD_OFFER, f"본문이 짧음: {len(data)}B")
    file_size, sha256, chunk_size, name_len = _OFFER_FIXED.unpack_from(data)

    if not 1 <= name_len <= MAX_NAME_BYTES:
        raise BadOffer(Reason.BAD_NAME, f"이름 길이 {name_len}B (1~{MAX_NAME_BYTES})")
    if len(data) < OFFER_FIXED_LEN + name_len:
        raise BadOffer(Reason.BAD_OFFER, f"이름이 잘림: {name_len}B 중 {len(data) - OFFER_FIXED_LEN}B")
    try:
        name = data[OFFER_FIXED_LEN : OFFER_FIXED_LEN + name_len].decode("utf-8")
    except UnicodeDecodeError:
        raise BadOffer(Reason.BAD_NAME, "이름이 올바른 UTF-8이 아님") from None

    if chunk_size == 0:
        raise BadOffer(Reason.BAD_OFFER, "조각 크기 0")
    offer = Offer(file_size, sha256, chunk_size, name)
    if offer.chunk_count > MAX_U32:
        raise BadOffer(Reason.BAD_OFFER, f"조각 수가 순번 범위를 넘음: {offer.chunk_count}")
    return offer


def encode_reason(reason: Reason) -> bytes:
    """REJECT, END_ACK, CANCEL 본문 (1B)."""
    return bytes([Reason(reason)])


def decode_reason(data: bytes) -> int:
    """이유·결과 코드를 읽는다.

    모르는 코드도 그대로 돌려준다 (부르는 쪽은 실패로 처리하면 된다).
    본문이 비어 있으면 Reason.OTHER로 본다.
    """
    return data[0] if data else Reason.OTHER
