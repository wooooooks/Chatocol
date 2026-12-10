import tempfile
import unittest
from pathlib import Path

from chatocol.storage.settings import Settings


class SettingsTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = temp.name

    def test_default_is_auto(self):
        self.assertEqual(Settings(self.folder).theme(), "auto")

    def test_theme_is_remembered(self):
        Settings(self.folder).set_theme("dark")
        self.assertEqual(Settings(self.folder).theme(), "dark")

    def test_unknown_theme_is_ignored(self):
        settings = Settings(self.folder)
        settings.set_theme("light")
        settings.set_theme("pink")
        self.assertEqual(settings.theme(), "light")

    def test_name_and_theme_are_kept_together(self):
        settings = Settings(self.folder)
        self.assertEqual(settings.name(), "")
        settings.set_name("김대리")
        settings.set_theme("dark")
        self.assertEqual((Settings(self.folder).name(), Settings(self.folder).theme()), ("김대리", "dark"))

    def test_sound_is_on_until_turned_off(self):
        self.assertTrue(Settings(self.folder).sound())
        Settings(self.folder).set_sound(False)
        self.assertFalse(Settings(self.folder).sound())

    def test_broken_file_falls_back_to_auto(self):
        for broken in ("{", "[]", '{"theme": 3}'):
            Path(self.folder, "settings.json").write_text(broken, encoding="utf-8")
            self.assertEqual(Settings(self.folder).theme(), "auto")


if __name__ == "__main__":
    unittest.main()
