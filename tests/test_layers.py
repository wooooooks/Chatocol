"""층 침범 검사: 규칙을 어기는 import가 있으면 실패한다.

실행: .\\.venv\\Scripts\\python.exe -m unittest discover -s tests -t .
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "chatocol"

# 각 층이 가져와도 되는 chatocol 내부 패키지
ALLOWED_INTERNAL = {
    "core": {"core"},
    "transport": {"transport", "core"},
    "storage": {"storage", "core"},
    "ui": {"ui", "core"},
}

# 각 층이 가져오면 안 되는 외부/표준 모듈
FORBIDDEN_EXTERNAL = {
    "core": {"scapy", "socket", "sqlite3", "tkinter", "argparse"},
    "ui": {"scapy", "socket", "sqlite3"},
    "storage": {"scapy", "socket"},
    "transport": {"sqlite3", "tkinter"},
}


def imports_of(path: Path) -> list[str]:
    """파일이 가져오는 모듈 이름 목록 (상대 import는 절대 이름으로 바꿈)."""
    parts = list(path.relative_to(ROOT).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
        package = parts
    else:
        package = parts[:-1]
    found = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = package[: len(package) - (node.level - 1)]
                name = ".".join(base + ([node.module] if node.module else []))
                found.append(name)
                # `from . import x` 형태는 x까지 이름에 포함해서 검사
                if not node.module:
                    found += [f"{name}.{a.name}" for a in node.names]
            else:
                found.append(node.module or "")
    return found


class LayerRules(unittest.TestCase):
    def test_layers_do_not_cross(self):
        errors = []
        for layer, allowed in ALLOWED_INTERNAL.items():
            for py in (PKG / layer).rglob("*.py"):
                for mod in imports_of(py):
                    top = mod.split(".")
                    rel = py.relative_to(ROOT)
                    if top[0] == "chatocol" and len(top) > 1:
                        if top[1] == "main" or top[1] not in allowed:
                            errors.append(f"{rel}: '{mod}' 는 {layer} 층에서 가져올 수 없음")
                    if top[0] in FORBIDDEN_EXTERNAL[layer]:
                        errors.append(f"{rel}: '{mod}' 는 {layer} 층에서 금지")
        self.assertEqual(errors, [], "\n" + "\n".join(errors))


if __name__ == "__main__":
    unittest.main()
