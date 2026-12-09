"""디스크 저장소 테스트 (임시 폴더 사용)."""
import errno
import hashlib
import os
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

from chatocol.storage.disk import DiskStore

Usage = namedtuple("Usage", "total used free")


class DiskStoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.store = DiskStore(self.dir / "recv")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_file_info_and_read_chunk(self):
        src = self.dir / "src.bin"
        data = os.urandom(3000)
        src.write_bytes(data)
        self.assertEqual(self.store.file_info(str(src)), (3000, hashlib.sha256(data).digest()))
        self.assertEqual(self.store.read_chunk(str(src), 1, 1400), data[1400:2800])
        self.assertEqual(self.store.read_chunk(str(src), 2, 1400), data[2800:])

    def test_write_out_of_order_and_commit(self):
        self.store.open_part("a.txt", 5, 2)
        self.store.write_chunk("a.txt", 2, b"e")
        self.store.write_chunk("a.txt", 0, b"ab")
        self.store.write_chunk("a.txt", 1, b"cd")
        self.assertTrue((self.dir / "recv" / "a.txt.part").exists())
        self.assertEqual(self.store.commit("a.txt"), "a.txt")
        self.assertEqual((self.dir / "recv" / "a.txt").read_bytes(), b"abcde")
        self.assertFalse((self.dir / "recv" / "a.txt.part").exists())

    def test_existing_name_gets_number(self):
        recv = self.dir / "recv"
        recv.mkdir()
        (recv / "a.txt").write_bytes(b"old")
        (recv / "a(1).txt").write_bytes(b"old1")
        self.store.open_part("a.txt", 3, 1400)
        self.store.write_chunk("a.txt", 0, b"new")
        self.assertEqual(self.store.commit("a.txt"), "a(2).txt")
        self.assertEqual((recv / "a.txt").read_bytes(), b"old")
        self.assertEqual((recv / "a(2).txt").read_bytes(), b"new")

    def test_discard_removes_part(self):
        self.store.open_part("a.txt", 3, 1400)
        self.store.write_chunk("a.txt", 0, b"abc")
        self.store.discard("a.txt")
        self.assertEqual(list((self.dir / "recv").iterdir()), [])

    def test_leftover_part_is_replaced(self):
        recv = self.dir / "recv"
        recv.mkdir()
        (recv / "a.txt.part").write_bytes(b"garbage from crash")
        self.store.open_part("a.txt", 2, 1400)
        self.store.write_chunk("a.txt", 0, b"ok")
        self.store.commit("a.txt")
        self.assertEqual((recv / "a.txt").read_bytes(), b"ok")

    def test_not_enough_space(self):
        with mock.patch("chatocol.storage.disk.shutil.disk_usage", return_value=Usage(100, 90, 10)):
            with self.assertRaises(OSError) as cm:
                self.store.open_part("big.bin", 11, 1400)
        self.assertEqual(cm.exception.errno, errno.ENOSPC)

    def test_close_cleans_parts(self):
        self.store.open_part("a.txt", 3, 1400)
        self.store.close()
        self.assertFalse((self.dir / "recv" / "a.txt.part").exists())


if __name__ == "__main__":
    unittest.main()
