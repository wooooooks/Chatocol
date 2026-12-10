"""채팅(명세서 11장): 두 사람의 채팅 루프를 로컬 연결로 번갈아 돌린다."""
import os
import re
import tempfile
import unittest
from unittest import mock

from chatocol.core.crypto import Identity
from chatocol.core.discovery import hello
from chatocol.core.header import MsgType, decode
from chatocol.storage.disk import DiskStore
from chatocol.storage.memory import MemoryPeers, MemoryStore
from chatocol.transport.local import LocalLink
from chatocol.ui.chat import Chat

A = b"\xaa" * 6
B = b"\xbb" * 6


class Pair:
    def __init__(self, drop=None, trusted=True):
        self.wire = []

        def watch(src, dst, payload):
            self.wire.append(payload)
            return bool(drop and drop(payload))

        link = LocalLink(watch)
        self.now = 0.0
        ids = Identity.generate(), Identity.generate()
        peers = MemoryPeers(), MemoryPeers()
        if trusted:
            peers[0].trust(B, ids[1].public)
            peers[1].trust(A, ids[0].public)
        self.shown = [], []
        self.a, self.b = (
            Chat(link.attach(mac), MemoryStore(), "received", ids[i], peers[i], "AB"[i],
                 show=self.shown[i].append, clock=lambda: self.now)
            for i, mac in enumerate((A, B))
        )
        self.a.target, self.b.target = B, A

    def run(self, seconds=3.0):
        end = self.now + seconds
        while self.now < end:
            self.a.step(0)
            self.b.step(0)
            self.now += 0.05

    def texts(self, who):
        # 받은 글은 "[시각] 이름: 글" 형태다 (안내줄은 제외)
        return [line for line in self.shown[who] if re.match(r"\[\d\d:\d\d\] ", line)]


def drop_once(msg_type):
    done = []

    def rule(payload):
        if not done and decode(payload)[0].msg_type is msg_type:
            done.append(1)
            return True
        return False

    return rule


@mock.patch("chatocol.ui.chat._print_safety", lambda *a: None)
class ChatTest(unittest.TestCase):
    def test_both_directions_in_order(self):
        p = Pair()
        p.a.type("안녕")
        p.a.type("점심 뭐 먹어?")
        p.b.type("김치찌개")
        p.run()
        self.assertEqual([t.split(": ", 1)[1] for t in p.texts(1)], ["안녕", "점심 뭐 먹어?"])
        self.assertEqual([t.split(": ", 1)[1] for t in p.texts(0)], ["김치찌개"])

    def test_text_is_not_readable_on_the_wire(self):
        p = Pair()
        p.a.type("TOP-SECRET")
        p.run()
        self.assertNotIn(b"TOP-SECRET", b"".join(p.wire))

    def test_lost_frames_show_the_text_exactly_once(self):
        for t in (MsgType.KEY_INIT, MsgType.KEY_RESP, MsgType.TEXT, MsgType.TEXT_ACK):
            with self.subTest(t.name):
                p = Pair(drop=drop_once(t))
                p.a.type("hello")
                p.run(5)
                self.assertEqual(len(p.texts(1)), 1)
                self.assertIsNone(p.a.sending)
                self.assertFalse([x for x in p.shown[0] if "실패" in x])

    def test_first_meeting_asks_both_before_showing(self):
        p = Pair(trusted=False)
        p.a.type("hello")
        p.run(1)
        self.assertEqual(len(p.a.questions), 1)
        p.a.type("y")
        p.run(3)
        self.assertEqual(p.texts(1), [])  # B가 확인하기 전에는 안 보임
        p.b.type("y")
        p.run(2)
        self.assertEqual(len(p.texts(1)), 1)
        p.a.type("again")  # 두 번째부터는 묻지 않는다
        p.run(2)
        self.assertEqual(len(p.texts(1)), 2)
        self.assertFalse(p.a.questions or p.b.questions)

    def test_refused_peer_is_not_shown(self):
        p = Pair(trusted=False)
        p.a.type("hello")
        p.run(1)
        p.a.type("y")
        p.run(1)
        p.b.type("n")
        p.run(2)
        self.assertEqual(p.texts(1), [])
        self.assertTrue(any("전달 실패" in x for x in p.shown[0]))

    def test_peer_that_is_off(self):
        p = Pair()
        p.a.type("hello")
        end = 15.0
        while p.now < end:
            p.a.step(0)
            p.now += 0.05
        self.assertTrue(any("전달 실패" in x for x in p.shown[0]))

    def test_typing_during_a_question_does_not_answer_it(self):
        p = Pair(trusted=False)
        p.a.type("hello")
        p.run(1)
        p.a.type("y")
        p.run(1)
        p.b.type("잠깐만")  # 질문이 떠 있는데 평소처럼 글을 침
        self.assertEqual(len(p.b.questions), 1)  # 거절되지 않았다
        self.assertEqual([t for _, t in p.b.outbox], ["잠깐만"])
        p.b.type("ㅛ")  # 한글 자판의 y
        p.run(2)
        self.assertEqual(len(p.texts(1)), 1)

    def test_unanswered_question_disappears(self):
        p = Pair(trusted=False)
        p.a.type("hello")
        p.run(1)
        p.a.type("y")
        p.run(1)
        self.assertEqual(len(p.b.questions), 1)
        p.run(70)
        self.assertEqual(len(p.b.questions), 0)
        self.assertTrue(any("시간이 지났" in x for x in p.shown[1]))

    def test_peer_that_joins_later_is_connected_with_its_name(self):
        p = Pair()
        p.a.target = None
        p.b.transport.send(A, hello(123))  # B가 켜지면서 상대를 찾음
        p.run(2)
        self.assertEqual(p.a.target, B)
        self.assertEqual(p.a.name_of(B), "B")

    def test_sender_sees_delivery_mark(self):
        p = Pair()
        p.a.type("hello")
        p.run()
        self.assertTrue(any("전달됨" in x for x in p.shown[0]))

    def test_file_and_text_go_together(self):
        p = Pair()
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "사진.bin")
            content = os.urandom(200_000)
            with open(path, "wb") as f:
                f.write(content)
            p.a.store = DiskStore()
            self.assertTrue(p.a.send_file(path))
            p.run(1)
            p.a.type("파일 보냈어")  # 수락을 기다리는 동안에도 글은 간다
            p.run(1)
            self.assertEqual(len(p.texts(1)), 1)
            self.assertEqual(len(p.b.questions), 1)
            p.b.type("y")
            p.run(30)  # 한 바퀴에 프레임 하나씩 처리하는 가상 시계
            p.a.store.close()
        self.assertEqual(p.b.store.saved, {"사진.bin": content})
        self.assertTrue(any("파일 전달됨" in x for x in p.shown[0]))

    def test_missing_file_is_reported(self):
        p = Pair()
        self.assertFalse(p.a.send_file("no-such-file"))

    def test_control_characters_are_neutralised(self):
        p = Pair()
        p.a.type("a\x1b[2Jb")
        p.run()
        self.assertNotIn("\x1b", p.texts(1)[0])


if __name__ == "__main__":
    unittest.main()
