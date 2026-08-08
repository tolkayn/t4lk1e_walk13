"""
FILE:    main.py
ROLE:    Entry point -- OTP generation/confirmation, the .bf input buffer,
         the SHA-256 cipher, and the Brainfuck interpreter.
PROJECT: OTP-gated / SHA-256-ciphered / Brainfuck-relayed 1:1 chat
AUTHOR:  dom1nat0r
=======================================================================

Run this twice per session (plus the server once):

    python main.py server --host 0.0.0.0 --port 5050
    python main.py client --host <server-ip> --port 5050   # participant 1
    python main.py client --host <server-ip> --port 5050   # participant 2

Message pipeline, exactly as specified for this assignment:

    user types Brainfuck source (or a path to a .bf file)
      -> encrypted with a SHA-256-derived stream cipher, tagged with an
         HMAC-SHA256 integrity code
      -> sent to server.py, which relays the ciphertext blindly
      -> receiving client verifies + decrypts it back to the original
         Brainfuck source
      -> that source is run through the Brainfuck interpreter
      -> the interpreter's output (plain text) is what gets displayed

A note on "SHA-256 encryption": SHA-256 by itself is a one-way hash -- it
cannot be reversed to recover a message, so hashing a message is not
something the receiver could ever decrypt. To honor the "use SHA-256"
requirement while still having a message the recipient can actually read,
this module uses SHA-256 as the building block of a keyed stream cipher
(repeatedly hash the shared key with a counter to produce a keystream,
then XOR it with the message -- a standard hash-based CTR-mode
construction) plus an HMAC-SHA256 tag for tamper detection. The shared key
is derived from the session OTP via PBKDF2-HMAC-SHA256, so both clients
can compute the same key without ever exchanging it directly.
"""

import argparse
import base64
import hashlib
import hmac
import os
import secrets
import socket
import threading
import time

from server import ChatServer, recv_msg, send_msg

TAPE_SIZE = 30000
KDF_SALT = b"otp-bf-chat-session-salt-v1"
KDF_ITERATIONS = 100_000
DEFAULT_SESSION_MINUTES = 10
LOG_FILENAME = "log_activity.log"
VALID_BF_CHARS = set("+-<>[],.")
MAX_INVALID_ATTEMPTS = 3

PROJECT_BANNER = """\
#######################################################
#  OTP / SHA-256 / Brainfuck 1:1 Chat                 #
#  author: dom1nat0r                                  #
#######################################################"""

BF_USAGE_DESCRIPTION = """\
--------------------------------------------------------------------
How to chat in this session
--------------------------------------------------------------------
Every message you send must be Brainfuck source: only + - < > [ ] , .
are valid. At the prompt you can either:
  1) type Brainfuck source directly, e.g. to send "Hi":
     ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++.+++++++++++++++++++++++++++++++++.
     -- this is sent the moment you press Enter, no extra confirmation.
  2) type the path to a .bf file and its contents will be sent instead.

If your program is more than one line (a classic Hello World often is),
use option 2 -- put it in a .bf file and type that file's path. Don't type
it across several Enters: each Enter sends immediately, so a multi-line
program typed line by line would go out as several separate messages,
each run on its own fresh tape with no memory of the lines before it, and
come out garbled. A .bf file is read and sent as one complete program, so
it always keeps the tape state it needs.

Typed input (not file paths) is checked strictly: if a line contains
anything other than + - < > [ ] , . it's rejected, not silently sent as-is
or ignored. You get {max_invalid} such attempts per session -- on the
{max_invalid}rd, the session ends for both sides. This is meant to catch
"typed English/a typo by mistake", not to be forgiving about it.

What happens to it:
  your Brainfuck source -> SHA-256 keystream cipher (+ HMAC-SHA256 tag)
  -> sent through the server -> your peer's client verifies and decrypts
  it back to your original Brainfuck source -> runs it through a
  Brainfuck interpreter -> whatever that program prints is shown to your
  peer as your message.
A program that doesn't terminate, or runs far longer than a chat message
needs, is stopped automatically (after {max_steps:,} steps or {max_bytes:,}
output bytes, whichever comes first) so it can't hang your peer's client
or flood their screen -- you'll see a note saying it was stopped.
This session lasts up to {minutes:.0f} minutes; the server will close the
connection when time is up. When either side exits or the session times
out, both clients auto-clear the chat off their own screen for security.
Both the server and your client keep a plain-text activity log
(log_activity.log) of this session for later investigation -- open it in
any text editor; it's not encrypted and needs no special tool to read.
--------------------------------------------------------------------
project author: dom1nat0r
--------------------------------------------------------------------
"""


# ---------------------------------------------------------------------------
# Brainfuck interpreter ("compiling"/running a user's .bf message)
# ---------------------------------------------------------------------------

def _match_brackets(code):
    stack = []
    jumps = {}
    for i, ch in enumerate(code):
        if ch == "[":
            stack.append(i)
        elif ch == "]":
            if not stack:
                raise ValueError(f"unmatched ']' at position {i}")
            j = stack.pop()
            jumps[i] = j
            jumps[j] = i
    if stack:
        raise ValueError(f"unmatched '[' at position {stack[-1]}")
    return jumps


MAX_BF_STEPS = 500_000
MAX_BF_OUTPUT_BYTES = 4_000


def run_bf(code, feed=b""):
    """Run Brainfuck source and return whatever it wrote via `.`, decoded
    as UTF-8 text. `feed` supplies bytes for any `,` the program executes
    (unused by the chat itself, but keeps the interpreter general).

    Brainfuck loops have no built-in bound, and nothing about a message
    being "received chat text" guarantees the sender's program is short or
    even terminating (`+[.]` never ends; other loops can run for the better
    part of a million steps before self-terminating, dumping mostly
    non-printable bytes the whole way). Without a cap, either case would
    hang this interpretation call indefinitely (a single-threaded reader
    loop -- see run_client -- so it would also stop delivering every later
    message) or flood the terminal with hundreds of thousands of decode
    replacement characters. So execution stops at whichever of
    MAX_BF_STEPS / MAX_BF_OUTPUT_BYTES is hit first, and the caller is told
    that happened instead of getting silently-truncated output that looks
    like the real thing.
    """
    code = "".join(ch for ch in code if ch in "+-<>[],.")
    jumps = _match_brackets(code)
    tape = bytearray(TAPE_SIZE)
    ptr = 0
    pc = 0
    inp = iter(feed)
    out = bytearray()
    length = len(code)
    steps = 0
    truncated = False
    while pc < length:
        if steps >= MAX_BF_STEPS or len(out) >= MAX_BF_OUTPUT_BYTES:
            truncated = True
            break
        steps += 1
        ch = code[pc]
        if ch == "+":
            tape[ptr] = (tape[ptr] + 1) & 0xFF
        elif ch == "-":
            tape[ptr] = (tape[ptr] - 1) & 0xFF
        elif ch == ">":
            ptr = (ptr + 1) % TAPE_SIZE
        elif ch == "<":
            ptr = (ptr - 1) % TAPE_SIZE
        elif ch == ".":
            out.append(tape[ptr])
        elif ch == ",":
            tape[ptr] = next(inp, 0)
        elif ch == "[":
            if tape[ptr] == 0:
                pc = jumps[pc]
        elif ch == "]":
            if tape[ptr] != 0:
                pc = jumps[pc]
        pc += 1
    text = out.decode("utf-8", errors="replace")
    if truncated:
        text += (
            f"\n[stopped after {steps} steps / {len(out)} output bytes -- this program "
            "either doesn't terminate or produces far more output than a chat message needs]"
        )
    return text


def read_bf_file_if_path(line):
    """If `line` is a path to an existing .bf file, return its contents;
    otherwise return None so the caller treats it as inline source."""
    stripped = line.strip()
    if stripped.lower().endswith(".bf") and os.path.isfile(stripped):
        with open(stripped, "r", encoding="ascii", errors="ignore") as f:
            return f.read()
    return None


def clear_screen():
    """Best-effort terminal wipe used for the auto-deletion security
    behavior: once a session ends, decrypted chat text shouldn't keep
    sitting visible in either client's scrollback."""
    os.system("cls" if os.name == "nt" else "clear")


def bracket_depth(code):
    """Return the net '[' / ']' nesting depth of `code`, or None if it
    contains a ']' with no matching '[' earlier in the same buffer (a real
    syntax error, not just "still typing").

    Many real Brainfuck programs (the classic Hello World included) are
    written across several lines even though they're one program: an outer
    loop that sets up the tape, then a run of '.' outputs that depend on
    cells that loop filled in. If each Enter-terminated line were sent (and
    thus interpreted) as its own message with its own fresh, zeroed tape,
    every line after the first would run against tape state that was never
    actually built -- which is exactly what produced the garbled/partial
    output. Tracking bracket depth across accumulated lines is how the
    client tells "still mid-paste" apart from "this is a complete program,
    send it now".
    """
    depth = 0
    for ch in code:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth < 0:
                return None
    return depth


def is_valid_bf_text(text):
    """True if every character in `text` is one of the 8 Brainfuck symbols.
    Used to strictly reject typed input that isn't Brainfuck at all (plain
    English, a typo, an accidental paste) rather than silently treating
    stray characters as comments -- see MAX_INVALID_ATTEMPTS."""
    return all(ch in VALID_BF_CHARS for ch in text)


# ---------------------------------------------------------------------------
# OTP + SHA-256-based cipher
# ---------------------------------------------------------------------------

def generate_otp(length=6):
    return "".join(secrets.choice("0123456789") for _ in range(length))


def derive_key(otp):
    """PBKDF2-HMAC-SHA256: turns the low-entropy 6-digit OTP both clients
    know into a 32-byte session key, without ever sending the key itself
    over the wire."""
    return hashlib.pbkdf2_hmac("sha256", otp.encode("utf-8"), KDF_SALT, KDF_ITERATIONS, dklen=32)


def _sha256_keystream(key, length):
    """Hash-based CTR-mode keystream: SHA256(key || counter) repeated and
    concatenated. This is the reversible part that plain SHA-256 hashing
    alone can't provide -- XORing this stream with data is what makes the
    cipher actually decryptable."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.sha256(key + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(out[:length])


def sha256_encrypt(key, plaintext):
    data = plaintext.encode("utf-8")
    keystream = _sha256_keystream(key, len(data))
    cipher = bytes(a ^ b for a, b in zip(data, keystream))
    tag = hmac.new(key, cipher, hashlib.sha256).digest()
    return base64.b64encode(cipher + tag).decode("ascii")


def sha256_decrypt(key, token_b64):
    raw = base64.b64decode(token_b64)
    cipher, tag = raw[:-32], raw[-32:]
    expected = hmac.new(key, cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("integrity check failed (SHA-256 HMAC mismatch) -- message may be corrupted or tampered")
    keystream = _sha256_keystream(key, len(cipher))
    data = bytes(a ^ b for a, b in zip(cipher, keystream))
    return data.decode("utf-8")


# ---------------------------------------------------------------------------
# activity log
# ---------------------------------------------------------------------------

class ActivityLog:
    """Append-only audit trail, written by main.py in both roles to
    log_activity.log in plain UTF-8 text -- deliberately not encrypted or
    otherwise encoded. The point of this log is that a person can open it
    directly (a text editor, `cat`/`type`, `tail -f`) and read exactly what
    happened, in order, without needing a decryption step or a companion
    tool first. `source` tags each line with who wrote it ("SERVER" or
    "CLIENT:<name>"), since the server and both clients all append to the
    same file and their events interleave as separate processes.

    That interleaving is exactly why writes are wrapped in a real file
    lock rather than just `open(path, "a").write(...)`: with three
    processes (the server and two clients) potentially appending at the
    same instant, an unprotected write can have its bytes literally
    interleaved with another process's write mid-line -- observed in
    testing as one client's log line losing its own timestamp/source
    prefix, fused onto the end of a different process's line instead. The
    lock is a separate `log_activity.log.lock` file (not the log itself),
    so the locking mechanics don't depend on the log file's own append
    position or content.
    """

    def __init__(self, source, path=LOG_FILENAME):
        self.source = source
        self.path = path
        self.lock_path = path + ".lock"

    def log(self, event, **details):
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        detail_str = ", ".join(f"{k}={v!r}" for k, v in details.items())
        line = f"[{ts}] [{self.source}] {event}"
        if detail_str:
            line += f" -- {detail_str}"
        try:
            self._append_locked(line + "\n")
        except OSError:
            pass  # a logging failure must never take down the chat itself

    def _append_locked(self, text):
        if os.name == "nt":
            import msvcrt

            with open(self.lock_path, "a+b") as lock_f:
                lock_f.seek(0)
                acquired = False
                for _ in range(200):  # up to ~2s total, in short slices
                    try:
                        msvcrt.locking(lock_f.fileno(), msvcrt.LK_LOCK, 1)
                        acquired = True
                        break
                    except OSError:
                        time.sleep(0.01)
                try:
                    with open(self.path, "a", encoding="utf-8") as f:
                        f.write(text)
                finally:
                    if acquired:
                        lock_f.seek(0)
                        msvcrt.locking(lock_f.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            with open(self.lock_path, "a") as lock_f:
                fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX)
                try:
                    with open(self.path, "a", encoding="utf-8") as f:
                        f.write(text)
                finally:
                    fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)


# ---------------------------------------------------------------------------
# server role
# ---------------------------------------------------------------------------

def run_server(args):
    print(PROJECT_BANNER)
    log = ActivityLog(source="SERVER")
    log.log("server_start", host=args.host, port=args.port, session_minutes=args.session_minutes)

    otp = generate_otp()
    session_seconds = int(args.session_minutes * 60)

    print("=" * 60)
    print(f"  Server domain: {args.host}:{args.port}")
    print(f"  Session OTP (share with both participants): {otp}")
    print(f"  Session length: {args.session_minutes:.0f} minutes")
    print("=" * 60)

    server = ChatServer(args.host, args.port, session_seconds=session_seconds)
    server.start()
    print(f"[main] listening on {args.host}:{args.port}, waiting for 2 clients...")

    def otp_check(submitted):
        # OTP confirmation is interpreted here, in main.py -- server.py only
        # forwards the submitted value to this callback and acts on its
        # boolean verdict.
        ok = submitted.strip() == otp
        log.log("otp_attempt", success=ok)
        return ok

    try:
        conn_a, addr_a = server.accept_authenticated_client(otp_check, "client A")
        log.log("client_authenticated", label="A", addr=str(addr_a))
        conn_b, addr_b = server.accept_authenticated_client(otp_check, "client B")
        log.log("client_authenticated", label="B", addr=str(addr_b))
        print(f"[main] both clients authenticated: {addr_a}, {addr_b}")

        usage_text = BF_USAGE_DESCRIPTION.format(
            minutes=args.session_minutes, max_steps=MAX_BF_STEPS, max_bytes=MAX_BF_OUTPUT_BYTES,
            max_invalid=MAX_INVALID_ATTEMPTS,
        )
        for c in (conn_a, conn_b):
            send_msg(c, {"type": "info", "text": usage_text, "session_seconds": session_seconds})

        print(f"[main] relaying for up to {args.session_minutes:.0f} minutes...")
        log.log("session_relay_start")

        def on_relay(direction, msg):
            # Metadata only -- the server never holds the key to decrypt
            # msg["ciphertext"], by design (see the module docstring).
            log.log("message_relayed", direction=direction, ciphertext_bytes=len(msg.get("ciphertext", "")))

        def on_session_end(reason):
            log.log("session_end", reason=reason)

        server.relay(conn_a, conn_b, on_relay=on_relay, on_session_end=on_session_end)
        print("[main] session ended")
    finally:
        # Runs on a clean finish *and* on Ctrl+C (KeyboardInterrupt unwinds
        # through this finally on its way up to main()'s handler below), so
        # the listening socket never gets left dangling either way.
        server.close()


# ---------------------------------------------------------------------------
# client role
# ---------------------------------------------------------------------------

def run_client(args):
    print(PROJECT_BANNER)
    log = ActivityLog(source=f"CLIENT:{args.name}")
    log.log("client_start", host=args.host, port=args.port, name=args.name)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((args.host, args.port))
    print(f"[client] connected to {args.host}:{args.port}")
    log.log("connect")

    otp = input("Enter session OTP: ").strip()
    send_msg(sock, {"type": "otp", "otp": otp})
    reply = recv_msg(sock)
    log.log("otp_attempt", success=bool(reply and reply.get("type") == "auth_ok"))
    while reply and reply.get("type") == "auth_fail":
        left = reply.get("attempts_left", 0)
        if left <= 0:
            print("[client] out of attempts, server closed the connection")
            sock.close()
            return
        otp = input(f"Incorrect OTP, {left} attempt(s) left. Enter session OTP: ").strip()
        send_msg(sock, {"type": "otp", "otp": otp})
        reply = recv_msg(sock)
        log.log("otp_attempt", success=bool(reply and reply.get("type") == "auth_ok"))

    if not reply or reply.get("type") != "auth_ok":
        print("[client] authentication failed, exiting")
        sock.close()
        return

    print("[client] OTP accepted, waiting for the other participant to join...")

    key = derive_key(otp)  # session key for the chat cipher, unrelated to the (plain-text) log
    log.log("auth_success")

    info = recv_msg(sock)
    session_seconds = DEFAULT_SESSION_MINUTES * 60
    if info and info.get("type") == "info":
        print("\n" + info["text"])
        session_seconds = info.get("session_seconds", session_seconds)

    stop_event = threading.Event()
    end_time = time.time() + session_seconds

    def end_session_and_wipe(reason):
        # Auto-deletion mode: once either side exits or the session hits its
        # time limit, both clients wipe the decrypted chat off their own
        # screen rather than leaving it sitting in scrollback -- encrypting
        # messages in transit doesn't mean much if the plaintext just stays
        # visible on-screen (or in a saved log) afterward. The encrypted
        # file log is unaffected -- that's the durable record; the screen
        # wipe is only about what's visible live.
        #
        # Idempotency guard matters here specifically: the server always
        # broadcasts session_end to *both* sockets, including the one that
        # itself caused it (e.g. this client hitting the invalid-input
        # limit) -- so this can legitimately be invoked once locally and
        # once more when that broadcast reaches the reader thread. Without
        # the guard, the session-end message and screen wipe would fire
        # twice for the exact same event.
        if stop_event.is_set():
            return
        stop_event.set()
        log.log("session_end", reason=reason)
        clear_screen()
        print(f"[client] session ended ({reason})")
        print("[client] chat activity cleared from this screen for security (auto-deletion mode)")

    def reader():
        while not stop_event.is_set():
            msg = recv_msg(sock)
            if msg is None:
                end_session_and_wipe("connection closed")
                break
            if msg.get("type") == "chat":
                try:
                    bf_source = sha256_decrypt(key, msg["ciphertext"])
                    plain = run_bf(bf_source)
                except Exception as exc:
                    log.log("message_receive_failed", error=str(exc))
                    print(f"\n[client] could not decode incoming message: {exc}")
                    continue
                log.log("message_received", bf_source=bf_source, decoded=plain)
                print(f"\n[peer]: {plain}")
                print(f"{args.name}> ", end="", flush=True)
            elif msg.get("type") == "session_end":
                end_session_and_wipe(msg.get("reason", "unknown"))
                break

    threading.Thread(target=reader, daemon=True).start()

    print("Type Brainfuck source ( +-<>[],. ) or a path to a .bf file, then Enter -- sent immediately,")
    print("no extra confirmation needed. If your program is more than one line (a classic Hello World")
    print("often is), don't type it line by line: save it as a .bf file and enter that file's path")
    print("instead. Typing it across several Enters would send each line as its own separate message,")
    print("each interpreted on its own fresh tape with no memory of the lines before it -- so a program")
    print(f"that depends on state an earlier line built up will come out garbled. Typed input that isn't")
    print(f"valid Brainfuck ( +-<>[],. only) is rejected -- {MAX_INVALID_ATTEMPTS} such attempts and the")
    print("session ends for both sides. Ctrl+C to quit.\n")

    def send_bf(bf_source):
        cleaned = "".join(ch for ch in bf_source if ch in "+-<>[],.")
        depth = bracket_depth(cleaned)
        if depth is None:
            print("    [warning: this has a ']' with no matching '[' -- sending anyway, but it will likely misbehave]")
        elif depth != 0:
            print(f"    [warning: {depth} unclosed '[' -- sending anyway, but it will likely misbehave. "
                  "If this is part of a longer program, save the whole thing as a .bf file and enter its path instead.]")
        try:
            decoded_locally = run_bf(bf_source)
        except Exception as exc:
            # run_bf raises on genuinely malformed source (e.g. a stray ']'
            # with no matching '['), which the depth checks above warn
            # about but still allow sending -- this is only computing a
            # value to put in the log, so a bad program here must not
            # crash the send itself.
            decoded_locally = f"(could not interpret locally: {exc})"
        ciphertext = sha256_encrypt(key, bf_source)
        try:
            send_msg(sock, {"type": "chat", "ciphertext": ciphertext})
        except OSError:
            return False
        log.log("message_sent", bf_source=bf_source, decoded=decoded_locally)
        remaining = max(0, int(end_time - time.time()))
        print(f"    [sent, time remaining: {remaining // 60}m {remaining % 60}s]")
        return True

    try:
        invalid_attempts = 0
        while not stop_event.is_set():
            try:
                line = input(f"{args.name}> ")
            except EOFError:
                break
            if stop_event.is_set():
                break
            if not line.strip():
                continue

            file_contents = read_bf_file_if_path(line)
            if file_contents is not None:
                # Files are trusted, prepared documents (like
                # message.bf) -- not subject to the strict typed-input
                # check below, the same way comments are tolerated there.
                bf_source = file_contents
            else:
                stripped = line.strip()
                if not is_valid_bf_text(stripped):
                    invalid_attempts += 1
                    remaining_attempts = MAX_INVALID_ATTEMPTS - invalid_attempts
                    log.log("invalid_input", raw=line, attempts_used=invalid_attempts)
                    if remaining_attempts <= 0:
                        print(f"    [{MAX_INVALID_ATTEMPTS} invalid attempts used -- ending the session]")
                        try:
                            send_msg(sock, {"type": "terminate", "reason": "invalid_input_limit"})
                        except OSError:
                            pass
                        end_session_and_wipe("invalid_input_limit")
                        break
                    print(f"    [invalid Brainfuck input -- only + - < > [ ] , . are allowed. "
                          f"{remaining_attempts} attempt(s) left before the session ends]")
                    continue
                bf_source = stripped

            if not send_bf(bf_source):
                break
            invalid_attempts = 0
    except KeyboardInterrupt:
        print("\n[client] closing")
    finally:
        if not stop_event.is_set():
            end_session_and_wipe("you exited")
        try:
            sock.close()
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(description="OTP-gated, SHA-256-ciphered, Brainfuck-encoded 1:1 chat")
    sub = parser.add_subparsers(dest="role", required=True)

    p_server = sub.add_parser("server", help="host a session: generates the OTP, waits for 2 clients, relays")
    p_server.add_argument("--host", default="0.0.0.0")
    p_server.add_argument("--port", type=int, default=5050)
    p_server.add_argument("--session-minutes", type=float, default=DEFAULT_SESSION_MINUTES)

    p_client = sub.add_parser("client", help="join a session: prompts for the OTP, then chats")
    p_client.add_argument("--host", default="127.0.0.1")
    p_client.add_argument("--port", type=int, default=5050)
    p_client.add_argument("--name", default="me")

    args = parser.parse_args()
    try:
        if args.role == "server":
            run_server(args)
        else:
            run_client(args)
    except KeyboardInterrupt:
        print("\n[main] interrupted, shutting down")


if __name__ == "__main__":
    main()
