#!/usr/bin/env python3
"""pwnkit 원격 어댑터 검증용 미니 서버 (stdlib only).

tests/remote_server.py [port]
  - 한 줄을 읽어 접두 비교, "score=N\n" + WIN/lose 응답
  - 접속마다 독립 처리, 30초 유휴 시 종료
"""
import socket
import sys
import threading

SECRET = "k9x"
HOST, PORT = "127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 9999


def handle(conn):
    with conn:
        conn.settimeout(10)
        buf = b""
        try:
            while b"\n" not in buf and len(buf) < 4096:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
        except socket.timeout:
            return
        line = buf.split(b"\n", 1)[0].decode("utf-8", "replace")
        n = 0
        while n < len(SECRET) and n < len(line) and line[n] == SECRET[n]:
            n += 1
        msg = f"score={n}\n"
        if n == len(SECRET):
            msg += "WIN flag{remote_secret_ok}\n"
        else:
            msg += "lose\n"
        try:
            conn.sendall(msg.encode())
        except OSError:
            pass


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(64)
    srv.settimeout(0.5)
    print(f"listening {HOST}:{PORT}", flush=True)
    with srv:
        while True:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except KeyboardInterrupt:
                break
            threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()