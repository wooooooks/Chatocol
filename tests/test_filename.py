"""파일 이름 검사 테스트 (명세서 6장 규칙 4, 7)."""
import unittest

from chatocol.core.filename import BadName, clean_name, numbered_name


class CleanName(unittest.TestCase):
    def test_ok_names(self):
        for raw in ("report.txt", "보고서 최종.docx", ".bashrc", "a.tar.gz", "CONSOLE.txt", "nul_file", "a" * 255):
            with self.subTest(raw=raw):
                self.assertEqual(clean_name(raw), raw)

    def test_path_removed(self):
        cases = {
            "../../etc/passwd": "passwd",
            "..\\..\\Windows\\evil.txt": "evil.txt",
            "/abs/path/a.txt": "a.txt",
            "C:\\Users\\x\\a.txt": "a.txt",
            "dir/sub\\mixed.txt": "mixed.txt",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(clean_name(raw), expected)

    def test_rejected(self):
        bad = [
            "", ".", "..", "dir/", "a/..",  # 비었거나 . ..
            "a\x00b.txt", "a\nb.txt", "tab\t.txt", "del\x7f.txt",  # 제어 문자
            "C:evil.txt", "file.txt:hidden", 'a"b', "a<b", "a>b", "a|b", "a?b", "a*b",  # 금지 문자
            "trailing.", "trailing ", "a.txt.",  # 끝이 점·공백
            "CON", "con", "nul.txt", "Aux.tar.gz", "COM1", "lpt9.log", "CON .txt",  # 예약 이름
            "가" * 86,  # 258B
        ]
        for raw in bad:
            with self.subTest(raw=raw), self.assertRaises(BadName):
                clean_name(raw)


class NumberedName(unittest.TestCase):
    def test_cases(self):
        self.assertEqual(numbered_name("a.txt", 1), "a(1).txt")
        self.assertEqual(numbered_name("a.tar.gz", 2), "a.tar(2).gz")
        self.assertEqual(numbered_name("README", 1), "README(1)")
        self.assertEqual(numbered_name(".bashrc", 1), ".bashrc(1)")


if __name__ == "__main__":
    unittest.main()
