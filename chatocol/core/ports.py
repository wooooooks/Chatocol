"""core가 바깥 세계에 요구하는 인터페이스 (포트).

core는 이 인터페이스만 알고, 실제 구현(이더넷, 가짜, UDP, 파일, SQLite)은
transport / storage 가 채운다. core는 구현이 무엇인지 모른다.
"""
from typing import Optional, Protocol


class Transport(Protocol):
    """프레임(바이트)을 주고받는 운반 계층."""

    @property
    def max_payload(self) -> int:
        """한 프레임에 실을 수 있는 Chatocol 헤더(14B)+데이터의 최대 바이트 수.

        이더넷은 1500, 다른 운반 계층은 다른 값일 수 있다. 프로토콜은 이 값을 따른다.
        (명세서 2장. 조각 크기 = min(1400, max_payload - 14 - 16))
        """

    def send(self, dst_mac: bytes, payload: bytes) -> None:
        """payload(Chatocol 헤더+데이터)를 dst_mac에게 보낸다."""

    def recv(self, timeout: float) -> Optional[tuple[bytes, bytes]]:
        """(src_mac, payload)를 반환한다. 시간 안에 못 받으면 None."""


class PeerStore(Protocol):
    """번호를 확인한 상대의 신원 공개키 목록."""

    def peer_key(self, mac: bytes) -> Optional[bytes]:
        """이 MAC으로 전에 확인한 키. 처음이면 None."""

    def trust(self, mac: bytes, public: bytes) -> None:
        """확인한 상대를 저장한다."""


class FileStore(Protocol):
    """받은 파일을 저장하고 보낼 파일을 읽는 저장소.

    name 은 core가 명세서 6장 규칙 4로 검사를 마친 이름이다.
    """

    # --- 보내는 쪽 ---
    def file_info(self, path: str) -> tuple[int, bytes]:
        """(파일 크기, SHA-256 해시 32B)를 반환한다. OFFER에 넣는다."""

    def read_chunk(self, path: str, index: int, chunk_size: int) -> bytes:
        """index * chunk_size 위치부터 최대 chunk_size 바이트를 읽는다."""

    # --- 받는 쪽 ---
    def open_part(self, name: str, total_size: int, chunk_size: int) -> None:
        """'name.part'를 만든다. chunk_size는 OFFER에 담겨 온 값이다."""

    def write_chunk(self, name: str, index: int, data: bytes) -> None:
        """index * chunk_size(open_part에서 받은 값) 위치에 data를 쓴다."""

    def commit(self, name: str) -> str:
        """.part를 최종 이름으로 바꾸고 실제 저장된 이름을 반환한다.

        같은 이름이 있으면 '이름(1).확장자'처럼 번호를 붙인다 (명세서 6장 규칙 7).
        """

    def discard(self, name: str) -> None:
        """'name.part'를 지운다."""
