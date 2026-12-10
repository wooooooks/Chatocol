"""이더넷 프레임 하나를 사람이 읽을 수 있게 풀어 쓴다 (관찰창용). 순수 로직.

각 칸(Field)은 프레임 안의 위치(start, length)를 함께 가져서, 화면에서
바이트를 색칠하거나 바이트를 눌러 뜻을 찾을 수 있다.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .discovery import clean_name_text
from .header import HEADER_LEN, DiscardFrame, MsgType, Reason, decode
from .messages import OFFER_FIXED_LEN, BadOffer, decode_offer, decode_reason

ETH_LEN = 14

REASONS = {
    Reason.OK: "성공",
    Reason.USER: "사용자가 거절/취소",
    Reason.BUSY: "다른 파일을 받는 중",
    Reason.NO_SPACE: "디스크 공간 부족",
    Reason.HASH_MISMATCH: "파일이 깨짐",
    Reason.BAD_NAME: "허용되지 않는 파일 이름",
    Reason.BAD_OFFER: "잘못된 요청",
    Reason.OTHER: "기타 오류",
}


@dataclass(frozen=True)
class Field:
    name: str
    start: int
    length: int
    value: str


@dataclass
class Frame:
    time: float
    raw: bytes
    dst: bytes
    src: bytes
    kind: str  # 메시지 종류 이름. 해석 못 하면 "?"
    summary: str
    fields: list[Field] = field(default_factory=list)
    resent: bool = False  # 같은 것을 다시 보냄
    problem: bool = False  # 거절, 취소, 실패, 해석 불가


def mac_text(mac: bytes) -> str:
    return ":".join(f"{b:02x}" for b in mac)


def _reason(code: int) -> str:
    try:
        return REASONS[Reason(code)]
    except ValueError:
        return f"알 수 없는 코드 0x{code:02X}"


class Dissector:
    """프레임을 차례로 넣으면 풀어 준다. 재전송 표시를 위해 본 것을 기억한다."""

    def __init__(self) -> None:
        self._seen: set[tuple[bytes, int, int, int]] = set()
        self._totals: dict[int, int] = {}  # 세션 → 전체 조각 수 (OFFER에서 앎)

    def dissect(self, time: float, raw: bytes) -> Frame:
        raw = bytes(raw)
        dst, src = raw[0:6], raw[6:12]
        fields = [
            Field("받는 곳 (MAC)", 0, 6, mac_text(dst)),
            Field("보낸 곳 (MAC)", 6, 6, mac_text(src)),
            Field("EtherType", 12, 2, "0x" + raw[12:14].hex().upper()),
        ]
        try:
            h, body = decode(raw[ETH_LEN:])
        except DiscardFrame as e:
            if len(raw) > ETH_LEN:
                fields.append(Field("해석할 수 없는 내용", ETH_LEN, len(raw) - ETH_LEN, str(e)))
            return Frame(time, raw, dst, src, "?", f"해석 불가: {e}", fields, problem=True)

        at = ETH_LEN
        fields += [
            Field("버전", at, 1, f"{h.version >> 4}.{h.version & 0x0F}"),
            Field("메시지 종류", at + 1, 1, f"0x{h.msg_type:02X} {h.msg_type.name}"),
            Field("플래그", at + 2, 1, "암호화됨" if h.encrypted else "암호화 안 됨"),
            Field("예약", at + 3, 1, "사용 안 함"),
            Field("세션 ID", at + 4, 4, f"{h.session_id:08X}"),
            Field("순번", at + 8, 4, str(h.seq)),
            Field("데이터 길이", at + 12, 2, f"{len(body)}B"),
        ]
        data_at = ETH_LEN + HEADER_LEN
        if h.encrypted:
            if body:
                fields.append(Field("잠긴 내용", data_at, len(body), f"{len(body)}B (읽을 수 없음)"))
            summary, problem = f"🔒 잠긴 {h.msg_type.name}", False
            if h.msg_type is MsgType.DATA:
                summary = f"🔒 잠긴 파일 조각 {h.seq + 1}번"
        else:
            summary, problem = self._describe(h.msg_type, h.session_id, h.seq, body, data_at, fields)

        end = data_at + len(body)
        if len(raw) > end:
            fields.append(Field("빈칸 채움", end, len(raw) - end, "이더넷 최소 길이를 맞추는 0"))

        key = (src, h.session_id, int(h.msg_type), h.seq)
        # 접속 확인(HELLO)은 원래 몇 초마다 반복하는 것이라 재전송이 아니다
        resent = key in self._seen and h.msg_type not in (MsgType.HELLO, MsgType.HELLO_ACK)
        self._seen.add(key)
        return Frame(time, raw, dst, src, h.msg_type.name, summary, fields, resent, problem)

    def _describe(
        self, t: MsgType, session: int, seq: int, body: bytes, at: int, fields: list[Field]
    ) -> tuple[str, bool]:
        total: Optional[int] = self._totals.get(session)
        of_total = f" / 전체 {total}" if total is not None else ""

        if t in (MsgType.TEXT, MsgType.TEXT_ACK, MsgType.READ):  # 정상이라면 항상 잠겨서 온다
            return "잠기지 않은 글 메시지", True
        if t is MsgType.HELLO:
            return "누구 있어?", False
        if t is MsgType.HELLO_ACK:
            name = clean_name_text(body.decode("utf-8", "replace"))
            if body:
                fields.append(Field("PC 이름", at, len(body), name))
            return f"나 있어: {name}", False
        if t in (MsgType.KEY_INIT, MsgType.KEY_RESP):
            if len(body) == 128:
                fields += [
                    Field("신원 공개키", at, 32, body[:32].hex()),
                    Field("임시 공개키", at + 32, 32, body[32:64].hex()),
                    Field("서명", at + 64, 64, body[64:].hex()),
                ]
            if t is MsgType.KEY_INIT:
                return "나 이런 사람이야. 열쇠 만들자", False
            return "나는 이런 사람이야. 좋아", False
        if t is MsgType.OFFER:
            try:
                offer = decode_offer(body)
            except BadOffer as e:
                fields.append(Field("잘못된 OFFER", at, len(body), e.detail))
                return f"잘못된 요청: {e.detail}", True
            self._totals[session] = offer.chunk_count
            name_len = len(offer.name.encode("utf-8"))
            fields += [
                Field("파일 크기", at, 8, f"{offer.file_size:,}B"),
                Field("파일 지문 (SHA-256)", at + 8, 32, offer.sha256.hex()),
                Field("조각 크기", at + 40, 2, f"{offer.chunk_size}B"),
                Field("이름 길이", at + 42, 2, f"{name_len}B"),
                Field("파일 이름", at + OFFER_FIXED_LEN, name_len, offer.name),
            ]
            return f"'{offer.name}' 보내도 될까? ({offer.file_size:,}B)", False
        if t is MsgType.ACCEPT:
            return "좋아, 보내", False
        if t is MsgType.DATA:
            if body:
                fields.append(Field("파일 조각", at, len(body), f"{len(body)}B"))
            return f"파일 조각 {seq + 1}번{of_total}", False
        if t is MsgType.ACK:
            return f"{seq + 1}번 조각까지 받았어", False
        if t is MsgType.END:
            return f"다 보냈어 (조각 {seq}개)", False

        code = decode_reason(body)
        if body:
            fields.append(Field("이유 코드", at, 1, f"0x{code:02X} {_reason(code)}"))
        if t is MsgType.END_ACK:
            if code == Reason.OK:
                return "똑같이 도착했어 (성공)", False
            return f"실패: {_reason(code)}", True
        if t is MsgType.REJECT:
            return f"거절할게: {_reason(code)}", True
        return f"취소: {_reason(code)}", True
