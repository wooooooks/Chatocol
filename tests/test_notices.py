"""파일 알림은 그 상대의 방에, 새 소식은 알림으로."""
import queue
import unittest

from chatocol.core.actions import AskUser, Finished
from chatocol.core.crypto import Identity
from chatocol.core.header import Reason
from chatocol.storage.memory import MemoryPeers, MemoryStore
from chatocol.ui.window import WindowChat

KIM, LEE = b"\xbb" * 6, b"\xcc" * 6


class Wire:
    max_payload = 1500

    def send(self, dst, payload):
        pass

    def recv(self, wait):
        return None


def drain(chat):
    out = []
    while not chat.events.empty():
        out.append(chat.events.get())
    return out


class FileNoteTest(unittest.TestCase):
    def setUp(self):
        self.chat = WindowChat(Wire(), MemoryStore(), "received", Identity.generate(), MemoryPeers(),
                               "나", events=queue.Queue())
        self.chat.target = LEE  # 이 대리와의 방을 보고 있다

    def test_received_file_is_noted_in_the_senders_room(self):
        self.chat._apply([AskUser(7, KIM, "a.txt", 3)])
        self.chat._apply([Finished(7, True, Reason.OK, "", "a.txt")])
        [note] = [e for e in drain(self.chat) if e[0] == "filenote"]
        self.assertEqual(note[1], KIM)
        self.assertIn("a.txt", note[2])

    def test_sent_file_is_noted_in_the_receivers_room(self):
        self.chat.file_peer = KIM
        self.chat.on_file_sent("a.txt", True, "")
        self.assertEqual(drain(self.chat), [("filenote", KIM, "파일 전달됨: a.txt")])


try:
    from chatocol.ui.web import Api
except ImportError:  # pywebview가 없는 PC
    Api = None


@unittest.skipIf(Api is None, "pywebview 없음")
class NotifyTest(unittest.TestCase):
    def setUp(self):
        self.api = Api(None, "나")
        self.alerts = []
        self.api._alert = lambda title, sound: self.alerts.append((title, sound))

    def test_new_text_alerts(self):
        self.api._notify([("text", KIM, "안녕")], None)
        self.assertEqual(self.alerts, [("Chatocol - 나", True)])

    def test_sound_can_be_turned_off(self):
        self.api.set_sound(False)
        self.api._notify([("text", KIM, "안녕")], None)
        self.assertEqual(self.alerts, [("Chatocol - 나", False)])

    def test_my_own_events_are_quiet(self):
        self.api._notify([("mine", KIM, "안녕"), ("sent", True, "")], {"question": None})
        self.assertEqual(self.alerts, [])

    def test_same_question_alerts_once(self):
        state = {"question": {"id": 5}}
        self.api._notify([], state)
        self.api._notify([], state)
        self.assertEqual(len(self.alerts), 1)


if __name__ == "__main__":
    unittest.main()
