"""시뮬레이터: 가짜 망 위에서 Sender와 Receiver를 가상 시계로 돌린다.

실제 시간은 흐르지 않는다. 할 일이 없으면 시계를 다음 타이머 시각으로 바로 옮긴다.
그래서 "30초 기다림" 같은 시나리오도 순식간에 끝난다.
"""
from __future__ import annotations

import random

from chatocol.core.actions import AskTrust, AskUser, Finished, Log, Send
from chatocol.core.crypto import Identity
from chatocol.core.header import MsgType
from chatocol.core.receiver import Receiver
from chatocol.core.secure import SecureReceiver, SecureSender
from chatocol.core.sender import Sender
from chatocol.storage.memory import MemoryPeers, MemoryStore
from chatocol.transport.fake import FakeNetwork

A = bytes.fromhex("aaaaaaaaaaaa")
B = bytes.fromhex("bbbbbbbbbbbb")
SID = 0x1234ABCD


class Sim:
    def __init__(
        self,
        content: bytes = b"hello chatocol",
        name: str = "report.txt",
        *,
        drop=None,
        mutate=None,
        user: str | None = "accept",  # "accept", "reject", None(답 안 함)
        user_delay: float = 1.0,
        a_max: int = 1500,
        b_max: int = 1500,
        store_b: MemoryStore | None = None,
        secure: bool = False,  # 잠금 층을 씌운다
        trust: bool = True,  # A가 번호 질문에 하는 답
    ) -> None:
        self.content = content
        self.net = FakeNetwork(drop, mutate)
        self.ta = self.net.attach(A, a_max)
        self.tb = self.net.attach(B, b_max)
        self.store_a = MemoryStore({"src": content})
        self.store_b = store_b or MemoryStore()
        self.sender = Sender(self.store_a, "src", name, B, SID, a_max)
        self.receiver = Receiver(self.store_b, b_max)
        self.peers_a, self.peers_b = MemoryPeers(), MemoryPeers()
        self.id_a, self.id_b = Identity.generate(), Identity.generate()
        if secure:
            self.sender = SecureSender(self.sender, self.id_a, self.peers_a)
            self.receiver = SecureReceiver(self.receiver, self.id_b, self.peers_b)
        self.trust = trust
        self.trust_asks: list[AskTrust] = []
        self.user = user
        self.user_delay = user_delay
        self.now = 0.0
        self.asks: list[AskUser] = []
        self._answers: list[tuple[float, int]] = []
        self.a_results: list[Finished] = []
        self.b_results: list[Finished] = []
        self.logs: list[str] = []

    def run(self, limit: float = 300.0) -> "Sim":
        self._apply(self.sender.start(self.now), self.ta)
        for _ in range(100_000):
            if self.net.pending():
                for transport, machine in ((self.tb, self.receiver), (self.ta, self.sender)):
                    got = transport.recv(0)
                    if got:
                        self._apply(machine.handle_frame(*got, self.now), transport)
                continue

            times = [t for t in (self.sender.next_timeout(), self.receiver.next_timeout()) if t is not None]
            times += [t for t, _ in self._answers]
            if not times:
                return self
            self.now = max(self.now, min(times))
            if self.now > limit:
                raise AssertionError(f"시뮬레이션이 {limit}초 안에 끝나지 않음")

            for due in [x for x in self._answers if x[0] <= self.now]:
                self._answers.remove(due)
                self._apply(self.receiver.answer(due[1], self.user == "accept", self.now), self.tb)
            self._apply(self.sender.handle_timeout(self.now), self.ta)
            self._apply(self.receiver.handle_timeout(self.now), self.tb)
        raise AssertionError("시뮬레이션 반복 횟수 초과")

    def _apply(self, actions, transport) -> None:
        for act in actions:
            if isinstance(act, Send):
                transport.send(act.dst, act.payload)
            elif isinstance(act, AskTrust):
                self.trust_asks.append(act)
                self._apply(self.sender.answer_trust(self.trust, self.now), transport)
            elif isinstance(act, AskUser):
                self.asks.append(act)
                if self.user is not None:
                    self._answers.append((self.now + self.user_delay, act.session_id))
            elif isinstance(act, Finished):
                (self.a_results if transport is self.ta else self.b_results).append(act)
            elif isinstance(act, Log):
                self.logs.append(act.text)

    # ----- 결과 확인용 -----

    @property
    def a(self) -> Finished:
        assert len(self.a_results) == 1, self.a_results
        return self.a_results[0]

    @property
    def b(self) -> Finished:
        assert len(self.b_results) == 1, self.b_results
        return self.b_results[0]

    def sent(self, msg_type: MsgType, seq: int | None = None) -> int:
        """망에 나간 프레임 수 (잃어버린 것 포함)."""
        return sum(
            1
            for d in self.net.history
            if d.header and d.header.msg_type is msg_type and (seq is None or d.header.seq == seq)
        )


# ----- 손실 규칙 -----

def drop_nth(msg_type: MsgType, n: int = 1, seq: int | None = None):
    """조건에 맞는 n번째 프레임 하나만 잃어버린다."""
    count = 0

    def rule(src, dst, h):
        nonlocal count
        if h and h.msg_type is msg_type and (seq is None or h.seq == seq):
            count += 1
            return count == n
        return False

    return rule


def cut_after(msg_type: MsgType, seq: int = 0):
    """조건에 맞는 프레임부터 모든 프레임을 잃어버린다 (선이 끊김)."""
    cut = False

    def rule(src, dst, h):
        nonlocal cut
        if h and h.msg_type is msg_type and h.seq == seq:
            cut = True
        return cut

    return rule


def random_loss(p: float, seed: int):
    rng = random.Random(seed)
    return lambda src, dst, h: rng.random() < p
