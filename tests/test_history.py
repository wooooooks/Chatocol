import os
import tempfile
import unittest

from chatocol.storage.disk import DiskStore
from chatocol.storage.history import History


class HistoryTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = os.path.join(temp.name, "history.db")
        self.history = self.open()

    def open(self):
        history = History(self.path)
        self.addCleanup(history.close)
        return history

    def test_messages_survive_restart(self):
        self.history.remember("bb", "김대리")
        self.history.add("bb", "theirs", "안녕", 1000)
        mine = self.history.add("bb", "mine", "반가워", 2000, "sending")
        self.history.set_state(mine, "ok", "")
        [(peer, name, messages)] = self.open().load()
        self.assertEqual((peer, name), ("bb", "김대리"))
        self.assertEqual([m["text"] for m in messages], ["안녕", "반가워"])
        self.assertEqual(messages[1]["state"], "ok")

    def test_unfinished_send_is_shown_as_failed(self):
        self.history.add("bb", "mine", "갔나?", 1000, "sending")
        self.assertEqual(self.history.load()[0][2][0]["state"], "bad")

    def test_waiting_message_stays_waiting(self):
        row = self.history.add("bb", "mine", "나중에", 1000, "waiting")
        [message] = self.open().load()[0][2]
        self.assertEqual((message["state"], message["id"]), ("waiting", row))

    def test_read_marks_only_that_message(self):
        for number in (11, 22):
            row = self.history.add("bb", "mine", str(number), number, "sending")
            self.history.set_state(row, "ok", str(number))
        self.history.read_by_peer([11])
        self.assertEqual([m["state"] for m in self.history.load()[0][2]], ["read", "ok"])

    def test_seen_by_me_clears_unread(self):
        row = self.history.add("bb", "theirs", "hi", 1)
        self.history.set_state(row, "unread", "33")
        self.history.seen_by_me("bb", [33])
        self.assertEqual(self.history.load()[0][2][0]["state"], "")

    def test_latest_conversation_comes_first(self):
        self.history.add("bb", "theirs", "1", 1)
        self.history.add("cc", "theirs", "2", 2)
        self.assertEqual([peer for peer, _, _ in self.history.load()], ["cc", "bb"])

    def test_clear_removes_only_that_peer_and_wipes_text(self):
        self.history.add("bb", "theirs", "SECRETWORD", 1)
        self.history.add("cc", "theirs", "남김", 2)
        self.history.clear("bb")
        self.assertEqual([peer for peer, _, _ in self.history.load()], ["cc"])
        self.history.close()
        with open(self.path, "rb") as f:
            self.assertNotIn(b"SECRETWORD", f.read())

    def test_left_rooms_are_remembered(self):
        self.history.hide("bb")
        self.history.hide("bb")
        self.history.hide("cc")
        self.history.unhide("cc")
        self.assertEqual(self.open().hidden(), ["bb"])

    def test_errors_do_not_escape(self):
        self.history.close()
        self.assertIsNone(self.history.add("bb", "mine", "x", 1))
        self.assertEqual(self.history.load(), [])


class ReceiveFolderTest(unittest.TestCase):
    def test_files_go_to_the_new_folder(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            store = DiskStore(first)
            store.set_dir(second)
            store.open_part("a.txt", 2, 10)
            store.write_chunk("a.txt", 0, b"hi")
            store.commit("a.txt")
            self.assertEqual(os.listdir(second), ["a.txt"])
            self.assertEqual(os.listdir(first), [])


if __name__ == "__main__":
    unittest.main()
