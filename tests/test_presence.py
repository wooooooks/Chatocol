"""상대가 나가고 들어오는 알림, 이름 바꾸기."""
import queue
import unittest

from chatocol.core.crypto import Identity
from chatocol.core.discovery import hello, read_hello_ack
from chatocol.storage.memory import MemoryPeers, MemoryStore
from chatocol.ui.window import OFFLINE_AFTER, WindowChat

ME, YOU = b"\xaa" * 6, b"\xbb" * 6


class Wire:
    max_payload = 1500

    def __init__(self):
        self.incoming, self.sent = [], []

    def send(self, dst, payload):
        self.sent.append((dst, payload))

    def recv(self, wait):
        return self.incoming.pop(0) if self.incoming else None


class PresenceTest(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.wire = Wire()
        self.chat = WindowChat(self.wire, MemoryStore(), "received", Identity.generate(), MemoryPeers(),
                               "나", events=queue.Queue(), clock=lambda: self.now)

    def hear(self):
        self.wire.incoming.append((YOU, hello(7)))
        self.chat.step(0)

    def notices(self):
        out = []
        while not self.chat.events.empty():
            event = self.chat.events.get()
            if event[0] == "presence":
                out.append(event[2])
        return out

    def test_first_meeting_is_silent(self):
        self.hear()
        self.assertEqual(self.notices(), [])

    def test_leaving_and_coming_back_are_told_once(self):
        self.hear()
        self.now += OFFLINE_AFTER + 1
        self.chat.step(0)
        self.chat.step(0)
        left = self.notices()
        self.assertEqual(len(left), 1)
        self.assertIn("나갔어요", left[0])
        self.hear()
        back = self.notices()
        self.assertEqual(len(back), 1)
        self.assertIn("다시 들어왔어요", back[0])

    def test_new_name_is_answered(self):
        self.chat.rename("김대리")
        self.hear()
        names = [read_hello_ack(p, 7) for dst, p in self.wire.sent if dst == YOU]
        self.assertIn("김대리", names)


if __name__ == "__main__":
    unittest.main()
