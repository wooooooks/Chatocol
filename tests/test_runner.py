"""4단계 통합 테스트: 실행 루프 + 디스크 저장소를 진짜 시간과 두 스레드로 돌린다.

랜카드 대신 LocalLink(스레드 사이 큐)를 쓴다. 회사에서는 이 자리에 Npcap 운반 계층이 들어간다.
"""
import hashlib
import os
import tempfile
import threading
import unittest
from pathlib import Path

from chatocol.core.header import DiscardFrame, MsgType, Reason, decode
from chatocol.core.receiver import Receiver
from chatocol.core.sender import Sender
from chatocol.storage.disk import DiskStore
from chatocol.transport.local import LocalLink
from chatocol.ui.runner import run_receive, run_send

A = b"\xaa" * 6
B = b"\xbb" * 6


def drop_first(msg_type, seq=None):
    done = False

    def rule(src, dst, payload):
        nonlocal done
        try:
            h = decode(payload)[0]
        except DiscardFrame:
            return False
        if not done and h.msg_type is msg_type and (seq is None or h.seq == seq):
            done = True
            return True
        return False

    return rule


class RealTimeTransfer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.src = self.dir / "보고서.bin"
        self.content = os.urandom(50_000)  # 조각 36개
        self.src.write_bytes(self.content)

    def tearDown(self):
        self.tmp.cleanup()

    def transfer(self, *, drop=None, answer=True):
        link = LocalLink(drop)
        ta, tb = link.attach(A), link.attach(B)
        store_a, store_b = DiskStore(), DiskStore(self.dir / "recv")
        receiver = Receiver(store_b, tb.max_payload)
        asked = []
        pending = []

        def ask(act):
            asked.append(act)
            pending.append((act.session_id, answer))

        recv_results = []
        t = threading.Thread(
            target=lambda: recv_results.extend(
                run_receive(receiver, tb, ask=ask, poll_answer=lambda: pending.pop() if pending else None,
                            report=lambda s: None, once=True)
            )
        )
        t.start()
        sender = Sender(store_a, str(self.src), self.src.name, B, 0xC0FFEE, ta.max_payload)
        result = run_send(sender, ta, report=lambda s: None)
        t.join(timeout=60)
        self.assertFalse(t.is_alive(), "받는 쪽 루프가 끝나지 않음")
        store_a.close()
        store_b.close()
        return result, recv_results, asked

    def test_normal(self):
        result, recv, asked = self.transfer()
        self.assertTrue(result.ok, result)
        self.assertEqual(len(asked), 1)
        saved = self.dir / "recv" / "보고서.bin"
        self.assertEqual(hashlib.sha256(saved.read_bytes()).digest(), hashlib.sha256(self.content).digest())
        self.assertEqual(recv[0].saved_name, "보고서.bin")
        self.assertEqual([p.name for p in (self.dir / "recv").iterdir()], ["보고서.bin"])

    def test_data_lost_recovers_in_real_time(self):
        result, recv, _ = self.transfer(drop=drop_first(MsgType.DATA, seq=5))
        self.assertTrue(result.ok, result)
        self.assertEqual((self.dir / "recv" / "보고서.bin").read_bytes(), self.content)

    def test_rejected(self):
        result, recv, _ = self.transfer(answer=False)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, Reason.USER)
        self.assertFalse((self.dir / "recv").exists() and any((self.dir / "recv").iterdir()))


if __name__ == "__main__":
    unittest.main()
