"""조립 지점 (composition root).

각 층을 연결하는 유일한 곳이다. 여기서만 ui, core, transport, storage를
모두 가져올 수 있다. 다른 곳에서는 tests/test_layers.py 규칙을 따른다.

사용법 (프로젝트 폴더에서, 가상환경 python으로):
  python -m chatocol list
  python -m chatocol recv --mac <내 MAC> [--dir received] [--once] [--yes]
  python -m chatocol send --mac <내 MAC> --to <상대 MAC> <파일>
  python -m chatocol view [--mac <내 MAC>]      # 관찰창 (주고받는 프레임 보기)
MAC은 02-00-00-00-00-0B, 02:00:00:00:00:0b 둘 다 된다.
"""
from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):  # 윈도우 콘솔에서 한글이 깨지지 않게
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    p = argparse.ArgumentParser(prog="chatocol", description="Chatocol: 2계층 파일 전송")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="네트워크 어댑터 목록")

    s = sub.add_parser("send", help="파일 보내기")
    s.add_argument("--mac", required=True, help="이 PC 어댑터 MAC")
    s.add_argument("--to", required=True, help="상대 MAC")
    s.add_argument("file")

    r = sub.add_parser("recv", help="파일 받기")
    r.add_argument("--mac", required=True, help="이 PC 어댑터 MAC")
    r.add_argument("--dir", default="received", help="저장 폴더 (기본: received)")
    r.add_argument("--once", action="store_true", help="한 건 받으면 종료")
    r.add_argument("--yes", action="store_true", help="묻지 않고 자동 수락 (테스트용)")

    v = sub.add_parser("view", help="관찰창: 주고받는 프레임 보기")
    v.add_argument("--mac", help="이 PC 어댑터 MAC (생략하면 기본 어댑터)")

    args = p.parse_args(argv)

    from chatocol.storage.disk import DiskStore
    from chatocol.transport.npcap import NpcapTransport, list_adapters, mac_bytes
    from chatocol.ui import cli

    if args.cmd == "list":
        print(f"{'mac':17}  실제  설명")
        for mac, desc, real in list_adapters():
            print(f"{mac:17}  {'예' if real else '-':4}  {desc}")
        return 0

    if args.cmd == "view":
        from chatocol.storage.pcap import write_pcap
        from chatocol.transport.capture import NpcapCapture
        from chatocol.ui.viewer import run_viewer

        try:
            capture = NpcapCapture(args.mac)
        except (RuntimeError, ValueError) as e:
            print(f"[오류] {e}")
            return 2
        try:
            return run_viewer(capture, write_pcap)
        finally:
            capture.close()

    from chatocol.core.crypto import Identity
    from chatocol.storage.keys import KeyStore

    try:
        to_mac = mac_bytes(args.to) if args.cmd == "send" else None
        keys = KeyStore()  # 사용자 폴더의 .chatocol
        identity = Identity(keys.load_or_create_identity(lambda: Identity.generate().private_bytes()))
        transport = NpcapTransport(args.mac)
    except (RuntimeError, ValueError, OSError) as e:
        print(f"[오류] {e}")
        return 2

    try:
        if args.cmd == "send":
            store = DiskStore()
            try:
                return cli.send(transport, store, args.file, to_mac, identity, keys)
            finally:
                store.close()
        store = DiskStore(args.dir)
        try:
            return cli.receive(
                transport, store, args.dir, identity, keys, auto_accept=args.yes, once=args.once
            )
        finally:
            store.close()
    finally:
        transport.close()


if __name__ == "__main__":
    sys.exit(main())
