"""UDP 길과 자동 선택. UDP는 이 PC 안(127.0.0.1)에서 실제 소켓으로 시험한다."""
import ipaddress
import os
import queue
import socket
import tempfile
import threading
import time
import unittest

from chatocol.core.crypto import Identity
from chatocol.storage.disk import DiskStore
from chatocol.storage.memory import MemoryPeers
from chatocol.transport.auto import DIRECT, UDP, AutoTransport
from chatocol.transport.udp import BROADCAST, MAGIC, UdpTransport
from chatocol.ui.window import WindowChat

A, B = b"\xaa" * 6, b"\xbb" * 6


class Loop:
    """127.0.0.0/8 을 '내 네트워크'로, 브로드캐스트는 127.0.0.1 로 대신한다."""

    class network:
        broadcast_address = "127.0.0.1"

        def __contains__(self, ip):
            return ip in ipaddress.IPv4Network("127.0.0.0/8")

    network = network()


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def udp_pair():
    pa, pb = free_port(), free_port()
    out = []
    for mac, port, other in ((A, pa, pb), (B, pb, pa)):
        t = AutoTransport(mac)
        t.add(UDP, lambda on_frame, m=mac, p=port, o=other, rec=t.record: UdpTransport(
            m, on_frame, record=rec, port=p, peer_port=o, networks=lambda: [Loop()]))
        out.append(t)
    return out


class UdpTest(unittest.TestCase):
    def setUp(self):
        self.a, self.b = udp_pair()
        self.addCleanup(self.a.close)
        self.addCleanup(self.b.close)

    def test_broadcast_then_reply(self):
        self.a.send(BROADCAST, b"hi")
        self.assertEqual(self.b.recv(2), (A, b"hi"))
        self.b.send(A, b"yo")
        self.assertEqual(self.a.recv(2), (B, b"yo"))
        self.assertEqual(len(self.a.frames.queue), 2)  # 패킷 분석에 둘 다 남는다

    def test_other_network_is_ignored(self):
        got = []
        udp = self.b.paths[UDP]
        udp._on_frame = lambda *x: got.append(x)
        udp._receive(B + A + MAGIC + b"x", "8.8.8.8")
        self.assertEqual(got, [])
        udp._receive(B + A + MAGIC + b"x", "127.0.0.9")
        self.assertEqual(len(got), 1)

    def test_messenger_and_file_over_udp(self):
        ids = Identity.generate(), Identity.generate()
        peers = MemoryPeers(), MemoryPeers()
        peers[0].trust(B, ids[1].public)
        peers[1].trust(A, ids[0].public)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        dirs = [os.path.join(tmp.name, n) for n in "ab"]
        stores = [DiskStore(d) for d in dirs]
        chats = [WindowChat(t, stores[i], dirs[i], ids[i], peers[i], "pc", events=queue.Queue())
                 for i, t in enumerate((self.a, self.b))]
        source = os.path.join(tmp.name, "data.bin")
        with open(source, "wb") as f:
            f.write(os.urandom(300_000))
        stop = threading.Event()

        def run(chat):
            while not stop.is_set():
                chat.step(0.005)
                if chat.questions:
                    chat._answer(True)

        got = []

        def wait_for(chat, kind, seconds=15):
            end = time.time() + seconds
            while time.time() < end:
                try:
                    event = chat.events.get(timeout=0.1)
                except queue.Empty:
                    continue
                if event[0] == kind:
                    return event
            self.fail(f"{kind} 알림이 오지 않음")

        threads = [threading.Thread(target=run, args=(c,)) for c in chats]
        chats[0].target = B
        chats[0].say("안녕")
        chats[0].send_file(source)
        for t in threads:
            t.start()
        try:
            got.append(wait_for(chats[1], "text")[2])
            end = time.time() + 15
            while time.time() < end and not os.path.exists(os.path.join(dirs[1], "data.bin")):
                time.sleep(0.05)
        finally:
            stop.set()
            for t in threads:
                t.join()
            for s in stores:
                s.close()
        self.assertEqual(got, ["안녕"])
        with open(source, "rb") as x, open(os.path.join(dirs[1], "data.bin"), "rb") as y:
            self.assertEqual(x.read(), y.read())


class Fake:
    def __init__(self, on_frame):
        self.on_frame, self.sent = on_frame, []

    def send(self, dst, payload):
        self.sent.append((dst, payload))

    def close(self):
        pass


class ChoiceTest(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.t = AutoTransport(A, clock=lambda: self.now)
        self.t.add(DIRECT, Fake)
        self.t.add(UDP, Fake)
        self.direct, self.udp = self.t.paths[DIRECT], self.t.paths[UDP]

    def counts(self):
        out = len(self.direct.sent), len(self.udp.sent)
        self.direct.sent.clear()
        self.udp.sent.clear()
        return out  # (직접, UDP)

    def hear(self, path):
        path.on_frame(B, b"x")
        return self.t.recv(0)

    def test_broadcast_uses_both(self):
        self.t.send(BROADCAST, b"hello")
        self.assertEqual(self.counts(), (1, 1))

    def test_prefers_udp_and_falls_back_to_direct(self):
        self.hear(self.direct)  # 직접으로만 들린 상대 (옛 버전)
        self.t.send(B, b"1")
        self.assertEqual(self.counts(), (1, 0))
        self.hear(self.udp)
        self.t.send(B, b"2")
        self.assertEqual(self.counts(), (0, 1))

    def test_repeat_goes_both_ways(self):
        self.hear(self.udp)
        self.t.send(B, b"1")
        self.counts()
        self.now += 1
        self.t.send(B, b"1")
        self.assertEqual(self.counts(), (1, 1))
        self.now += 10
        self.t.send(B, b"1")
        self.assertEqual(self.counts(), (0, 1))

    def test_follows_the_path_peer_actually_uses(self):
        self.udp.on_frame(B, b"hello", True)  # 모두에게 보낸 것은 UDP로도 들리지만
        self.t.recv(0)
        self.hear(self.direct)  # 나에게는 직접으로 보내 온다 (내 UDP가 상대에게 안 닿는 경우)
        self.udp.on_frame(B, b"hello", True)
        self.t.recv(0)
        self.t.send(B, b"1")
        self.assertEqual(self.counts(), (1, 0))

    def test_chosen_mode_is_kept(self):
        self.t.mode = DIRECT
        self.t.send(BROADCAST, b"hello")
        self.assertEqual(self.counts(), (1, 0))
        self.assertIsNone(self.hear(self.udp))  # 고르지 않은 길로 온 것은 안 받는다
        self.assertEqual(self.hear(self.direct), (B, b"x"))

    def test_chosen_path_missing_uses_what_exists(self):
        t = AutoTransport(A, mode=DIRECT)
        t.add(UDP, Fake)
        t.send(BROADCAST, b"hello")
        self.assertEqual(len(t.paths[UDP].sent), 1)


if __name__ == "__main__":
    unittest.main()
