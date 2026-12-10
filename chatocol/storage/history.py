"""대화 기록을 내 PC의 SQLite 파일(.chatocol/history.db)에 보관한다.

글은 잠그지 않고 저장한다 (전송 중에만 암호화). 이 PC 계정을 쓰는 사람은
읽을 수 있으므로 화면에서 지울 수 있게 한다.
기록을 못 써도 대화는 계속돼야 해서, 연 뒤의 오류는 밖으로 던지지 않는다.
"""
from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import Optional

PER_PEER = 300  # 화면에 다시 불러오는 최근 개수

_SCHEMA = """
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  peer TEXT NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL,
  state TEXT NOT NULL, detail TEXT NOT NULL, at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS by_peer ON messages (peer, id);
CREATE TABLE IF NOT EXISTS peers (peer TEXT PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS hidden (peer TEXT PRIMARY KEY);
"""


class History:
    def __init__(self, path: Optional[str] = None) -> None:
        file = Path(path) if path else Path.home() / ".chatocol" / "history.db"
        file.parent.mkdir(parents=True, exist_ok=True)
        # 화면 스레드와 대화 스레드가 함께 쓴다
        self._db = sqlite3.connect(file, check_same_thread=False)
        self._lock = threading.Lock()
        self._db.execute("PRAGMA secure_delete = ON")  # 지운 글이 파일에 남지 않게
        self._db.executescript(_SCHEMA)

    def add(self, peer: str, kind: str, text: str, at: int, state: str = "") -> Optional[int]:
        """kind는 "mine", "theirs", "note", "myfile", "theirfile". at은 밀리초 단위 시각."""
        cursor = self._write(
            "INSERT INTO messages (peer, kind, text, state, detail, at) VALUES (?, ?, ?, ?, '', ?)",
            (peer, kind, text, state, at),
        )
        return cursor.lastrowid if cursor else None

    def set_state(self, message_id: int, state: str, detail: str) -> None:
        self._write("UPDATE messages SET state = ?, detail = ? WHERE id = ?", (state, detail, message_id))

    # 읽음 표시: 글 번호를 detail 칸에 적어 둔다 (내 글은 state "ok", 받은 글은 "unread")

    def read_by_peer(self, session_ids) -> None:
        """상대가 읽은 내 글."""
        for number in session_ids:
            self._write("UPDATE messages SET state = 'read', detail = '' "
                        "WHERE kind = 'mine' AND state = 'ok' AND detail = ?", (str(number),))

    def seen_by_me(self, peer: str, session_ids) -> None:
        for number in session_ids:
            self._write("UPDATE messages SET state = '', detail = '' "
                        "WHERE peer = ? AND kind = 'theirs' AND state = 'unread' AND detail = ?",
                        (peer, str(number)))

    def remember(self, peer: str, name: str) -> None:
        self._write("INSERT OR REPLACE INTO peers VALUES (?, ?)", (peer, name))

    def clear(self, peer: str) -> None:
        self._write("DELETE FROM messages WHERE peer = ?", (peer,))

    def hide(self, peer: str) -> None:
        """채팅방을 나간 상대. 목록에 보이지 않게 기억한다."""
        self._write("INSERT OR IGNORE INTO hidden VALUES (?)", (peer,))

    def unhide(self, peer: str) -> None:
        self._write("DELETE FROM hidden WHERE peer = ?", (peer,))

    def hidden(self) -> list[str]:
        with self._lock:
            try:
                return [peer for (peer,) in self._db.execute("SELECT peer FROM hidden")]
            except sqlite3.Error:
                return []

    def load(self) -> list[tuple[str, str, list[dict]]]:
        """대화가 있는 상대를 최근 순으로: (상대, 이름, 메시지들)."""
        with self._lock:
            try:
                found = self._db.execute(
                    "SELECT m.peer, COALESCE(p.name, '') FROM messages m LEFT JOIN peers p ON p.peer = m.peer "
                    "GROUP BY m.peer ORDER BY MAX(m.id) DESC"
                ).fetchall()
                out = []
                for peer, name in found:
                    rows = self._db.execute(
                        "SELECT id, kind, text, state, detail, at FROM messages WHERE peer = ? ORDER BY id DESC LIMIT ?",
                        (peer, PER_PEER),
                    ).fetchall()
                    out.append((peer, name, [self._message(*row) for row in reversed(rows)]))
                return out
            except sqlite3.Error:
                return []

    def close(self) -> None:
        with self._lock:
            self._db.close()

    @staticmethod
    def _message(row_id: int, kind: str, text: str, state: str, detail: str, at: int) -> dict:
        if state == "sending":  # 전달 확인을 받기 전에 창을 닫았다
            state, detail = "bad", "확인하기 전에 종료됨"
        return {"id": row_id, "kind": kind, "text": text, "state": state, "detail": detail, "at": at}

    def _write(self, sql: str, values: tuple):
        with self._lock:
            try:
                with self._db:
                    return self._db.execute(sql, values)
            except sqlite3.Error:
                return None
