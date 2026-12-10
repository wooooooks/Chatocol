"""상대 찾기(명세서 10장) 테스트."""
import threading
import unittest

from chatocol.core.crypto import Identity
from chatocol.core.discovery import BROADCAST, hello, hello_ack, read_hello_ack
from chatocol.core.dissect import Dissector
from chatocol.core.header import MsgType, decode
from chatocol.core.receiver import Receiver
from chatocol.core.secure import SecureReceiver
from chatocol.storage.memory import MemoryPeers, MemoryStore
from chatocol.ui.runner import find_peers

A = b"\xaa" * 6
B = b"\xbb" * 6


def receiver(name="옆자리"):
    return SecureReceiver(Receiver(MemoryStore(), 1500), Identity.generate(), MemoryPeers(), name=name)


class Discovery(unittest.TestCase):
    def test_receiver_answers_hello_with_its_name(self):
        reply = receiver().handle_frame(A, hello(7), 0.0)
        self.assertEqual(len(reply), 1)
        self.assertEqual(reply[0].dst, A)
        self.assertEqual(read_hello_ack(reply[0].payload, 7), "옆자리")

    def test_answer_to_another_search_is_ignored(self):
        self.assertIsNone(read_hello_ack(hello_ack(7, "x"), 8))
        self.assertIsNone(read_hello_ack(hello(7), 7))
        self.assertIsNone(read_hello_ack(b"junk", 7))

    def test_control_characters_are_removed_from_names(self):
        self.assertEqual(read_hello_ack(hello_ack(1, "\x1b[2Jevil\r\n"), 1), "[2Jevil")

    def test_long_name_is_cut(self):
        _, body = decode(hello_ack(1, "가" * 100))
        self.assertLessEqual(len(body), 64)

    def test_find_peers_lists_each_pc_once(self):
        sent = []

        class Net:
            max_payload = 1500
            inbox = []

            def send(self, dst, payload):
                sent.append(dst)
                for mac, who in ((A, "a"), (B, "b")):
                    self.inbox.append((mac, hello_ack(decode(payload)[0].session_id, who)))

            def recv(self, timeout):
                if self.inbox:
                    return self.inbox.pop(0)
                threading.Event().wait(timeout)
                return None

        self.assertEqual(find_peers(Net(), seconds=0.3), [(A, "a"), (B, "b")])
        self.assertEqual(set(sent), {BROADCAST})

    def test_viewer_describes_hello(self):
        eth = BROADCAST + A + b"\x88\xb5"
        asked = Dissector().dissect(0, eth + hello(1))
        answered = Dissector().dissect(0, eth + hello_ack(1, "옆자리"))
        self.assertEqual(asked.kind, MsgType.HELLO.name)
        self.assertIn("누구", asked.summary)
        self.assertIn("옆자리", answered.summary)
        self.assertFalse(answered.problem)


if __name__ == "__main__":
    unittest.main()
