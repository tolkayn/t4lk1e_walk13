"""
FILE:    server.py
ROLE:    Socket transport layer for the OTP-gated 1:1 Brainfuck chat.
PROJECT: OTP-gated / SHA-256-ciphered / Brainfuck-relayed 1:1 chat
AUTHOR:  dom1nat0r
=======================================================================

This module owns the TCP plumbing only: framing messages on the wire,
accepting connections, running the OTP handshake, and relaying already-
enciphered chat payloads between two authenticated sockets for up to
`session_seconds`. It never generates or compares an OTP itself and never
encrypts, decrypts, or interprets a message -- those decisions belong to
main.py (see its module docstring for why: the assignment requires OTP
*confirmation* to be interpreted there, and encryption/Brainfuck are a
client-side concern so the server can stay a dumb, content-blind relay).
"""

import json
import socket
import struct
import threading


def send_msg(sock, obj):
    """Send one length-prefixed JSON message."""
    payload = json.dumps(obj).encode("utf-8")
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except OSError:
            # A peer that disconnects abruptly (closing the terminal,
            # killing the process, a network drop) often surfaces here as
            # ConnectionResetError/ConnectionAbortedError rather than the
            # clean "recv() returns b''" of a graceful close -- this is
            # especially common on Windows. Treat it the same as a clean
            # EOF so callers (the relay's disconnect handling) don't have
            # to care which one happened.
            return None
        if not chunk:
            return None
        buf += chunk
    return buf


def recv_msg(sock):
    """Receive one length-prefixed JSON message, or None on clean EOF."""
    header = _recv_exact(sock, 4)
    if header is None:
        return None
    (length,) = struct.unpack(">I", header)
    data = _recv_exact(sock, length)
    if data is None:
        return None
    return json.loads(data.decode("utf-8"))


class ChatServer:
    """Owns the listening socket, the OTP handshake wiring, and the relay
    loop between exactly two authenticated clients."""

    def __init__(self, host, port, session_seconds=600, max_otp_attempts=3):
        self.host = host
        self.port = port
        self.session_seconds = session_seconds
        self.max_otp_attempts = max_otp_attempts
        self._listener = None

    def start(self):
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind((self.host, self.port))
        self._listener.listen(2)
        return self._listener

    def accept_authenticated_client(self, otp_check, label):
        """Block until a client connects and submits an OTP that
        `otp_check(submitted: str) -> bool` accepts.

        `otp_check` is supplied by main.py -- this is what makes main.py,
        not this module, the place where OTP confirmation is interpreted.
        This method only shuttles the submitted value to that callback and
        acts on its verdict.
        """
        while True:
            conn, addr = self._listener.accept()
            attempts = 0
            authenticated = False
            try:
                while attempts < self.max_otp_attempts:
                    msg = recv_msg(conn)
                    if msg is None or msg.get("type") != "otp":
                        break
                    attempts += 1
                    if otp_check(msg.get("otp", "")):
                        send_msg(conn, {"type": "auth_ok"})
                        authenticated = True
                        break
                    remaining = self.max_otp_attempts - attempts
                    send_msg(conn, {"type": "auth_fail", "attempts_left": remaining})
            except OSError:
                # Candidate dropped mid-handshake (e.g. right after sending
                # a correct OTP but before the ack arrived) -- treat it the
                # same as a failed/abandoned attempt rather than letting it
                # crash the server's wait for both seats.
                authenticated = False
            if authenticated:
                print(f"[server] {label} authenticated from {addr}")
                return conn, addr
            print(f"[server] {label} candidate {addr} failed OTP, closing")
            try:
                conn.close()
            except OSError:
                pass

    def relay(self, conn_a, conn_b, on_relay=None, on_session_end=None):
        """Continuously relay 'chat' messages between the two authenticated
        clients until the session timer expires, either side drops, or
        either side explicitly asks to end the session (a 'terminate'
        message -- e.g. main.py's client sends one after too many invalid
        Brainfuck inputs). Payloads are opaque ciphertext here -- this
        layer never decrypts or inspects them, matching the requirement
        that message ciphering happen around the server hop, not inside it.

        `on_relay(direction, msg)` and `on_session_end(reason)`, if given,
        are fired for each relayed chat message and once when the session
        ends -- this is how main.py's server-side activity log observes
        traffic metadata (byte counts, timing, end reason) without this
        module needing to know anything about logging or encryption
        itself.
        """
        stop_event = threading.Event()

        def end_session(reason):
            if stop_event.is_set():
                return
            stop_event.set()
            if on_session_end:
                try:
                    on_session_end(reason)
                except Exception:
                    pass
            for c in (conn_a, conn_b):
                try:
                    send_msg(c, {"type": "session_end", "reason": reason})
                except OSError:
                    pass

        timer = threading.Timer(self.session_seconds, end_session, args=("time_up",))
        timer.daemon = True
        timer.start()

        def pump(src, dst, direction):
            while not stop_event.is_set():
                msg = recv_msg(src)
                if msg is None:
                    end_session("peer_disconnected")
                    return
                msg_type = msg.get("type")
                if msg_type == "chat":
                    if on_relay:
                        try:
                            on_relay(direction, msg)
                        except Exception:
                            pass
                    try:
                        send_msg(dst, msg)
                    except OSError:
                        end_session("send_failed")
                        return
                elif msg_type == "terminate":
                    end_session(msg.get("reason", "client_terminated"))
                    return

        t1 = threading.Thread(target=pump, args=(conn_a, conn_b, "A->B"), daemon=True)
        t2 = threading.Thread(target=pump, args=(conn_b, conn_a, "B->A"), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        timer.cancel()
        for c in (conn_a, conn_b):
            try:
                c.close()
            except OSError:
                pass

    def close(self):
        if self._listener:
            try:
                self._listener.close()
            except OSError:
                pass
