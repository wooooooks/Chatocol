"""읽음 표시: 두 대화(WindowChat)를 메모리로 이어서 처음부터 끝까지."""
import queue
import unittest

from chatocol.core.crypto import Identity
from chatocol.core.text import read_ids
from chatocol.storage.memory import MemoryPeers, MemoryStore
from chatocol.ui.window import WindowChat

A, B = b"\xaa" * 6, b"\xbb" * 6


class Net:
    def __init__(self):
        self.boxes = {A: [], B: []}

    def wire(self, mac):
        net = self

        class Wire:
            max_payload = 1500

            def send(self, dst, payload):
                for other, box in net.boxes.items():
                    if other != mac and dst in (other, b"\xff" * 6):
                        box.append((mac, payload))

            def recv(self, wait):
                return net.boxes[mac].pop(0) if net.boxes[mac] else None

        return Wire()


class ReadTest(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        net = Net()
        ids = Identity.generate(), Identity.generate()
        peers = MemoryPeers(), MemoryPeers()
        peers[0].trust(B, ids[1].public)
        peers[1].trust(A, ids[0].public)
        self.a, self.b = (
            WindowChat(net.wire(mac), MemoryStore(), "received", ids[i], peers[i], "pc",
                       events=queue.Queue(), clock=lambda: self.now)
            for i, mac in enumerate((A, B))
        )
        self.seen = {self.a: [], self.b: []}
        self.run_for(1)

    def run_for(self, seconds):
        for _ in range(int(seconds * 20)):
            self.now += 0.05
            for chat in (self.a, self.b):
                chat.step(0)
                while not chat.events.empty():
                    self.seen[chat].append(chat.events.get())

    def of(self, chat, kind):
        return [e for e in self.seen[chat] if e[0] == kind]

    def test_sender_learns_which_message_was_read(self):
        self.a.target = B
        self.a.say("첫째")
        self.a.say("둘째")
        self.run_for(2)
        first, second = self.of(self.b, "text")
        self.assertEqual(self.of(self.a, "read"), [])  # 아직 안 읽음
        self.b.mark_read(A, [first[3]])
        self.run_for(2)
        [read] = self.of(self.a, "read")
        self.assertEqual(read[2], (first[3],))
        # 보낸 쪽이 아는 번호와 같아야 화면에서 그 글을 찾는다
        self.assertEqual([e[4] for e in self.of(self.a, "sent")], [first[3], second[3]])
        self.assertIsNone(self.b.read_sending)

    def test_receipt_waits_while_peer_is_offline(self):
        self.b.last_seen[A] = self.now - 60
        self.b.mark_read(A, [5])
        self.b._send_reads()
        self.assertIsNone(self.b.read_sending)
        self.assertEqual(self.b.reads, {A: [5]})

    def test_bad_length_is_ignored(self):
        self.assertEqual(read_ids(b"abc"), ())
        self.assertEqual(read_ids(b""), ())
        self.assertEqual(read_ids((7).to_bytes(4, "big")), (7,))


if __name__ == "__main__":
    unittest.main()
