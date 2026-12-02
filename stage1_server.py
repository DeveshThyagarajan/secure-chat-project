import socket
from framing import recv_frame, send_frame

HOST = "127.0.0.1"
PORT = 5000


def main() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(1)
    print(f"[Stage 1 Server] Listening on {HOST}:{PORT}...")

    conn, addr = srv.accept()
    print(f"[Stage 1 Server] Connected by {addr}")

    try:
        while True:
            data = recv_frame(conn)
            msg = data.decode("utf-8", errors="replace")
            print(f"[Client]: {msg}")

            reply = f"OK: {len(data)} bytes".encode("utf-8")
            send_frame(conn, reply)
    except ConnectionError:
        print("[Stage 1 Server] Client disconnected.")
    finally:
        conn.close()
        srv.close()


if __name__ == "__main__":
    main()