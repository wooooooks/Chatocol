"""신원 키·상대 목록 저장 테스트."""
import tempfile
import unittest
from pathlib import Path

from chatocol.core.crypto import Identity
from chatocol.storage.keys import KeyStore


def new_key():
    return Identity.generate().private_bytes()


class KeyStoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name) / ".chatocol"
        self.store = KeyStore(str(self.folder))

    def test_identity_is_created_once_and_kept(self):
        first = self.store.load_or_create_identity(new_key)
        self.assertEqual(KeyStore(str(self.folder)).load_or_create_identity(new_key), first)

    def test_damaged_identity_is_not_replaced(self):
        self.folder.mkdir()
        (self.folder / "identity.key").write_bytes(b"short")
        with self.assertRaises(ValueError):
            self.store.load_or_create_identity(new_key)
        self.assertEqual((self.folder / "identity.key").read_bytes(), b"short")

    def test_trusted_peer_is_remembered(self):
        mac, key = b"\x01" * 6, b"\x02" * 32
        self.assertIsNone(self.store.peer_key(mac))
        self.store.trust(mac, key)
        self.assertEqual(KeyStore(str(self.folder)).peer_key(mac), key)

    def test_damaged_peer_list_is_not_treated_as_empty(self):
        self.folder.mkdir()
        (self.folder / "peers.json").write_text("{broken", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.store.peer_key(b"\x01" * 6)


if __name__ == "__main__":
    unittest.main()
