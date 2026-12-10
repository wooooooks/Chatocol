"""조립 지점 (composition root).

각 층을 연결하는 유일한 곳이다. 여기서만 ui, core, transport, storage를
모두 가져올 수 있다. 다른 곳에서는 tests/test_layers.py 규칙을 따른다.

사용법 (프로젝트 폴더에서, 가상환경 python으로):
  python -m chatocol list
  python -m chatocol recv [--dir received] [--once] [--yes] [--name 이름]
  python -m chatocol send <파일>                 # 상대를 자동으로 찾아 고른다
  python -m chatocol app                         # 메신저 창 (양쪽 PC에서 켠다. messenger.bat)
  python -m chatocol chat                        # 까만 창 채팅
  (--mac <내 MAC>, --to <상대 MAC> 으로 직접 지정할 수도 있다)
  윈도우: receive.bat 더블클릭 = 받기, send.bat 위에 파일 끌어다 놓기 = 보내기
  python -m chatocol view [--mac <내 MAC>]      # 관찰창 (주고받는 프레임 보기)
MAC은 02-00-00-00-00-0B, 02:00:00:00:00:0b 둘 다 된다.
"""
from __future__ import annotations

import argparse
import platform
import sys


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):  # 윈도우 콘솔에서 한글이 깨지지 않게
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    p = argparse.ArgumentParser(prog="chatocol", description="Chatocol: 2계층 파일 전송")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="네트워크 어댑터 목록")

    s = sub.add_parser("send", help="파일 보내기")
    s.add_argument("--mac", help="이 PC 어댑터 MAC (생략하면 기본 어댑터)")
    s.add_argument("--to", help="상대 MAC (생략하면 찾아서 고른다)")
    s.add_argument("file", nargs="?", default="")

    r = sub.add_parser("recv", help="파일 받기")
    r.add_argument("--mac", help="이 PC 어댑터 MAC (생략하면 기본 어댑터)")
    r.add_argument("--name", default=platform.node(), help="상대 목록에 보일 이름 (기본: 컴퓨터 이름)")
    r.add_argument("--dir", default="received", help="저장 폴더 (기본: received)")
    r.add_argument("--once", action="store_true", help="한 건 받으면 종료")
    r.add_argument("--yes", action="store_true", help="묻지 않고 자동 수락 (테스트용)")

    c = sub.add_parser("chat", help="채팅")
    c.add_argument("--mac", help="이 PC 어댑터 MAC (생략하면 기본 어댑터)")
    c.add_argument("--name", default=platform.node(), help="상대에게 보일 이름 (기본: 컴퓨터 이름)")
    c.add_argument("--dir", default="received", help="받은 파일 저장 폴더")

    g = sub.add_parser("app", help="메신저 창")
    g.add_argument("--mac", help="이 PC 어댑터 MAC (생략하면 기본 어댑터)")
    g.add_argument("--name", default=platform.node(), help="상대에게 보일 이름 (기본: 컴퓨터 이름)")
    g.add_argument("--dir", default="received", help="받은 파일 저장 폴더")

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
    from chatocol.transport.capture import default_mac

    try:
        to_mac = mac_bytes(args.to) if args.cmd == "send" and args.to else None
        keys = KeyStore()  # 사용자 폴더의 .chatocol
        identity = Identity(keys.load_or_create_identity(lambda: Identity.generate().private_bytes()))
        transport = NpcapTransport(args.mac or default_mac())
    except (RuntimeError, ValueError, OSError) as e:
        print(f"[오류] {e}")
        if args.cmd == "app":
            from chatocol.ui.window import show_error

            show_error(str(e))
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
            if args.cmd == "app":
                import queue

                from chatocol.ui.window import WindowChat, run_window

                chat = WindowChat(transport, store, args.dir, identity, keys, args.name, events=queue.Queue())
                try:
                    from chatocol.ui.web import run_web
                except ImportError:  # pywebview가 없으면 단순한 창으로
                    return run_window(chat, args.name)
                from chatocol.storage.settings import Settings

                return run_web(chat, args.name, Settings())
            if args.cmd == "chat":
                from chatocol.ui.chat import Chat, run_chat

                return run_chat(Chat(transport, store, args.dir, identity, keys, args.name))
            return cli.receive(
                transport, store, args.dir, identity, keys,
                auto_accept=args.yes, once=args.once, name=args.name,
            )
        finally:
            store.close()
    finally:
        transport.close()


if __name__ == "__main__":
    sys.exit(main())
