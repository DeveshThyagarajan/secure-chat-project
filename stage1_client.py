
import socket
from framing import recv_frame, send_frame

HOST = "127.0.0.1"
PORT = 5000


def main():
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        client.connect((HOST, PORT))
        print("[Stage 1 Client] Connected to server.")
        print("Type your message. Type 'exit' to quit.")

        while True:
            message = input("You: ")

            if message.lower() == "exit":
                break

            data = message.encode("utf-8")

            # Send message using 4-byte length framing
            send_frame(client, data)

            # Receive server response
            reply = recv_frame(client)
            print("[Server]:", reply.decode("utf-8"))

    except ConnectionError:
        print("[Stage 1 Client] Server disconnected.")

    except ConnectionRefusedError:
        print("[Stage 1 Client] Could not connect. Is the server running?")

    finally:
        client.close()
        print("[Stage 1 Client] Disconnected.")


if __name__ == "__main__":
    main()
