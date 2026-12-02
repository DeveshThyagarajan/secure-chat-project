import socket
import struct


def send_frame(sock: socket.socket, data: bytes) -> None:
    """Prefix data with a 4-byte big-endian length and send all bytes."""
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Keep reading from the socket until exactly n bytes are received."""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed before receiving expected bytes")
        buf += chunk
    return buf


def recv_frame(sock: socket.socket) -> bytes:
    """Read the 4-byte length header, then read the exact message payload."""
    (n,) = struct.unpack(">I", recv_exact(sock, 4))
    return recv_exact(sock, n)