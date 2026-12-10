"""실행 루프: sans-IO 상태 기계를 진짜 시계와 운반 계층으로 돌린다.

    while True:
        할 일 처리 (Send → transport.send, AskUser → 사용자에게 묻기, ...)
        "프레임이 오거나, 다음 타이머 시각이 되거나, 0.1초" 중 먼저 오는 것까지 기다림
        프레임이 왔으면 handle_frame, 타이머 시각이 지났으면 handle_timeout

운반 계층과 저장소는 바깥(main.py)에서 만들어 넘겨준다. 이 파일은 core와 포트만 안다.
"""
from __future__ import annotations

import secrets
import time
from typing import Callable, Optional

from chatocol.core.actions import Action, AskTrust, AskUser, Finished, Log, Send
from chatocol.core.discovery import BROADCAST, hello, read_hello_ack
from chatocol.core.ports import Transport
from chatocol.core.receiver import Phase, Receiver
from chatocol.core.sender import Sender

POLL = 0.1  # 사용자 답, Ctrl+C를 확인하는 간격

Clock = Callable[[], float]
Report = Callable[[str], None]


def _wait_time(deadline: Optional[float], now: float) -> float:
    if deadline is None:
        return POLL
    return min(POLL, max(0.0, deadline - now))


def find_peers(transport: Transport, seconds: float = 1.5, clock: Clock = time.monotonic) -> list[tuple[bytes, str]]:
    """받기를 켜 둔 PC를 찾는다. (MAC, 이름) 목록. 잃어버릴 수 있어서 몇 번 외친다."""
    session_id = secrets.randbits(32)
    found: dict[bytes, str] = {}
    end = clock() + seconds
    next_hello = 0.0
    while (now := clock()) < end:
        if now >= next_hello:
            transport.send(BROADCAST, hello(session_id))
            next_hello = now + 0.5
        got = transport.recv(min(POLL, end - now))
        if got:
            name = read_hello_ack(got[1], session_id)
            if name is not None:
                found[got[0]] = name
    return sorted(found.items())


def run_send(
    sender: Sender,
    transport: Transport,
    *,
    report: Report = print,
    progress: Callable[[Sender], None] | None = None,
    ask_trust: Callable[[AskTrust], None] | None = None,
    poll_trust: Callable[[], Optional[bool]] | None = None,
    clock: Clock = time.monotonic,
) -> Finished:
    """파일 하나를 보내고 결과를 돌려준다. Ctrl+C면 CANCEL을 보내고 끝낸다.

    ask_trust / poll_trust: 처음 만난 상대의 번호를 확인받을 때 쓴다 (암호화할 때).
    """
    actions = sender.start(clock())
    try:
        while True:
            for act in actions:
                if isinstance(act, AskTrust) and ask_trust:
                    ask_trust(act)
            _apply(actions, transport, report)
            if sender.result is not None:
                return sender.result
            if progress:
                progress(sender)
            answer = poll_trust() if poll_trust else None
            if answer is not None:
                actions = sender.answer_trust(answer, clock())
                continue
            actions = _step(sender, transport, clock)
    except KeyboardInterrupt:
        _apply(sender.cancel(clock()), transport, report)
        assert sender.result is not None
        return sender.result


def run_receive(
    receiver: Receiver,
    transport: Transport,
    *,
    ask: Callable[[AskUser], None],
    poll_answer: Callable[[], Optional[tuple[int, bool]]],
    report: Report = print,
    on_finished: Callable[[Finished], None] | None = None,
    progress: Callable[[Receiver], None] | None = None,
    once: bool = False,
    clock: Clock = time.monotonic,
) -> list[Finished]:
    """파일을 받는다. once면 한 건이 끝나면 돌아온다. 아니면 Ctrl+C까지 계속 받는다.

    ask: 사용자에게 묻기 시작 (바로 돌아와야 함. 답은 poll_answer로 나중에 꺼낸다)
    poll_answer: 사용자 답이 있으면 (session_id, 수락 여부), 없으면 None
    """
    results: list[Finished] = []
    actions: list[Action] = []
    try:
        while True:
            for act in actions:
                if isinstance(act, AskUser):
                    ask(act)
                elif isinstance(act, Finished):
                    results.append(act)
                    if on_finished:
                        on_finished(act)
            _apply(actions, transport, report)
            if once and results:
                return results
            if progress and receiver.active and receiver.active.phase is Phase.RECEIVING:
                progress(receiver)

            answer = poll_answer()
            if answer is not None:
                actions = receiver.answer(answer[0], answer[1], clock())
                continue
            actions = _step(receiver, transport, clock)
    except KeyboardInterrupt:
        for act in receiver.cancel(clock()):
            if isinstance(act, Finished):
                results.append(act)
                if on_finished:
                    on_finished(act)
            _apply([act], transport, report)
        return results


def _step(machine, transport: Transport, clock: Clock) -> list[Action]:
    """프레임 하나 또는 타이머 하나를 처리한다."""
    deadline = machine.next_timeout()
    got = transport.recv(_wait_time(deadline, clock()))
    now = clock()
    actions: list[Action] = []
    if got is not None:
        actions += machine.handle_frame(got[0], got[1], now)
    deadline = machine.next_timeout()
    if deadline is not None and now >= deadline:
        actions += machine.handle_timeout(now)
    return actions


def _apply(actions: list[Action], transport: Transport, report: Report) -> None:
    for act in actions:
        if isinstance(act, Send):
            transport.send(act.dst, act.payload)
        elif isinstance(act, Log):
            report(act.text)
