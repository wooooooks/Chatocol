"""core가 바깥 세계에 요구하는 인터페이스 (포트).

core는 이 인터페이스만 알고, 실제 구현(이더넷, 가짜, UDP, 파일, SQLite)은
transport / storage 가 채운다. core는 구현이 무엇인지 모른다.
"""
from typing import Optional, Protocol


class Transport(Protocol):
    """프레임(바이트)을 주고받는 운반 계층."""

    @property
    def max_payload(self) -> int:
        """한 프레임에 실을 수 있는 Chatocol 헤더+데이터의 최대 바이트 수.

        이더넷은 1500, 다른 운반 계층은 다른 값일 수 있다. 프로토콜은 이 값을 따른다.
        """

    def send(self, dst_mac: bytes, payload: bytes) -> None:
        """payload(Chatocol 헤더+데이터)를 dst_mac에게 보낸다."""

    def recv(self, timeout: float) -> Optional[tuple[bytes, bytes]]:
        """(src_mac, payload)를 반환한다. 시간 안에 못 받으면 None."""


class FileStore(Protocol):
    """받은 파일을 저장하고 보낼 파일을 읽는 저장소."""

    def read_chunk(self, path: str, index: int, size: int) -> bytes: ...

    def open_part(self, name: str, total_size: int) -> None: ...

    def write_chunk(self, name: str, index: int, data: bytes) -> None: ...

    def commit(self, name: str) -> str:
        """.part를 최종 이름으로 바꾸고 실제 저장된 이름을 반환한다."""

    def discard(self, name: str) -> None: ...
