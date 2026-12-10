"""모든 파일에 문법 오류가 없는지 본다 (main.py처럼 다른 테스트가 안 부르는 것까지)."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class CompileTest(unittest.TestCase):
    def test_every_source_file_compiles(self):
        for path in (ROOT / "chatocol").rglob("*.py"):
            with self.subTest(path=path.name):
                compile(path.read_text(encoding="utf-8-sig"), str(path), "exec")


if __name__ == "__main__":
    unittest.main()
