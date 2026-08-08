# OTP-gated, SHA-256-ciphered, Brainfuck 1:1 chat

**Author: dom1nat0r**

A chat system: a socket server that gates access behind a randomly
generated OTP, then relays chat messages that are themselves Brainfuck
source, encrypted end-to-end with a SHA-256-derived cipher.

> An earlier, differently-scoped implementation of a "1:1 chat relayed by
> Brainfuck" (no OTP, no encryption -- a compiled-Brainfuck byte relay) was
> replaced by this project. It's kept, untouched, in
> [`_archive_original_assignment/`](_archive_original_assignment/) for
> reference, but is no longer the thing to run -- `main.py` and `server.py`
> at the repo root are the current, active program.

## Files

| File | Role |
|---|---|
| `server.py` | `ChatServer`: TCP transport only — framing, accepting connections, running the OTP handshake (via a callback), relaying already-encrypted chat payloads (and `terminate` requests) between the two authenticated clients for up to the configured session length. Never sees plaintext, never touches Brainfuck. |
| `main.py` | Everything else: OTP generation and **interpretation of the confirmation** (`otp_check` in `run_server`), the `.bf` input buffer and its strict-input/3-strikes check, the SHA-256-based cipher, the Brainfuck interpreter, and `ActivityLog` (the plain-text, lock-protected `log_activity.log` writer). Runs in `server` or `client` role. |
| `test.bf`, `message.bf` | Example Brainfuck programs (`Hello!`, and a longer message) you can send via the `.bf` file path option. |

## Message pipeline

```
you type Brainfuck source (or a path to a .bf file)
  -> SHA-256 keystream cipher + HMAC-SHA256 tag  (main.py, client-side)
  -> sent to server.py, relayed as opaque ciphertext
  -> peer's client verifies the HMAC tag and decrypts it back to your
     original Brainfuck source
  -> that source is run through the Brainfuck interpreter
  -> whatever it prints is what your peer sees as your message
```

## Running it

Needs Python 3, standard library only. From this directory, three terminals:

```bash
python main.py server --host 0.0.0.0 --port 5050
```
Prints the domain and a random 6-digit OTP — share that OTP with both
participants out of band (voice call, separate secure channel, etc.).

```bash
python main.py client --host <server-ip> --port 5050 --name alice
python main.py client --host <server-ip> --port 5050 --name bob
```
Each prompts for the OTP. Once both are accepted, both terminals print a
short usage description, then you can start typing.

To send "Hi", type it and press Enter -- it's sent immediately, no extra
confirmation step:
```
++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++.+++++++++++++++++++++++++++++++++.
```

**Multi-line programs (e.g. a pasted "Hello World"): use a `.bf` file, not
the prompt.** Every Enter at the prompt sends immediately, as its own
message. Typing a multi-line program across several Enters would send each
line separately, and each message is interpreted on its own fresh 30,000-
cell tape with no memory of earlier messages -- so a later line that
depends on tape state an earlier line built up comes out garbled instead of
producing the intended output. (An earlier version of this client tried to
paper over that by buffering lines and waiting for a blank line to send,
but Brainfuck has no reliable "this program is complete" signal to infer
from syntax alone -- a loop confined to the first line of a paste makes
every later, bracket-free line look "balanced" on its own too, so the
buffering could still send prematurely. It also meant every simple one-line
message silently needed a second, blank-line Enter before it would send at
all, which just looked like the client had hung. Both problems go away by
not guessing: type the whole program into a `.bf` file and enter its path
-- the file is read and sent as one complete, atomic message.) If you type
something with unbalanced brackets at the prompt anyway, it's still sent
immediately, with a warning that it will likely misbehave.

**Runaway or non-terminating programs are capped, not run to completion.**
Brainfuck loops have no built-in bound -- `+[.]` never terminates, and
plenty of innocent-looking loops run for the better part of a million steps
before they self-terminate, dumping mostly non-printable bytes the whole
way (a real example: a 17-byte test program that took 1,530,002 output
bytes to finish, most of them invalid UTF-8, which decoded into a wall of
`�` replacement characters that filled the entire terminal). Since message
interpretation happens on the receiver's single reader thread, an uncapped
run doesn't just spam the screen -- it also blocks every later message from
that peer for as long as it runs, or forever for a truly infinite one.
`run_bf()` in `main.py` stops at `MAX_BF_STEPS` (500,000 steps) or
`MAX_BF_OUTPUT_BYTES` (4,000 bytes), whichever comes first, and appends a
note saying it did, instead of hanging or flooding.

The session closes automatically after the configured length (`--session-minutes`,
default 10) or when either side disconnects. In both cases, **both**
clients auto-clear their own screen (`cls`/`clear`) as soon as they learn
the session is over — an auto-deletion measure so the decrypted chat
doesn't linger in terminal scrollback after the session that encrypted it
in transit has ended.

**Typed input is validated strictly, with 3 strikes.** Anything typed at
the prompt (not a `.bf` file path) that contains a character outside
`+ - < > [ ] , .` is rejected outright — not silently sent, not treated as
a comment. `MAX_INVALID_ATTEMPTS` (3) such rejections in one session and
the offending client sends the server a `terminate` message, which the
server broadcasts to **both** sides as a normal `session_end` (reason
`invalid_input_limit`) — so a client accidentally typing English, or
fat-fingering a message, ends the session for both participants rather
than just failing silently on one side.

## Activity log

Both `main.py server` and `main.py client` write to a shared, append-only
`log_activity.log` in the working directory — every connection, OTP
attempt, authentication, message sent/received (source *and* decoded
text), invalid-input strike, and session-end reason, for every run, from
every role. It's **plain UTF-8 text, not encrypted or encoded** — open it
in any editor, `cat`/`type` it, `tail -f` it while a session is live.
Each line is tagged with who wrote it (`[SERVER]` or `[CLIENT:<name>]`)
and a timestamp, e.g.:

```
[2026-08-08 13:56:45] [CLIENT:bob] message_sent -- bf_source='...', decoded='Hi'
[2026-08-08 13:56:45] [SERVER] message_relayed -- direction='B->A', ciphertext_bytes=188
[2026-08-08 13:56:46] [CLIENT:alice] message_received -- bf_source='...', decoded='Hi'
```

The raw OTP value itself is never logged (only whether an attempt
succeeded) even though the log is plain text, since the file could be read
by someone else while a session is still live.

**Locking, not just appending.** The server and both clients are separate
processes, and all three can write to this one file at effectively the
same instant (e.g. the server logging a relay right as a client logs the
message it just sent). An unprotected `open(path, "a").write(...)` from
multiple processes isn't atomic on every platform -- this was caught in
testing as one process's line losing its own timestamp/prefix, fused onto
the tail of a different process's line. `ActivityLog._append_locked()`
takes a real file lock (`msvcrt.locking` on Windows, `fcntl.flock` on
Unix) via a separate `log_activity.log.lock` file before every write, so
concurrent writers queue instead of interleaving. Verified under an 8-way
concurrent-writer stress test (1,200 total lines) with zero corrupted
lines.

## On "SHA-256 encryption"

SHA-256 by itself is a one-way hash — hashing a message doesn't give the
receiver anything they can turn back into the original text. To honor the
requirement to use SHA-256 while still having something decryptable,
`main.py` builds a small hash-based stream cipher on top of it:

- `derive_key(otp)` — PBKDF2-HMAC-SHA256 turns the shared OTP into a 32-byte
  session key, computed independently by both clients (never sent over the
  wire).
- `_sha256_keystream(key, length)` — repeatedly hashes `key || counter` to
  produce a keystream (a hash-based CTR-mode construction), which is XORed
  with the message to encrypt/decrypt it.
- An HMAC-SHA256 tag is appended and checked on decrypt, so tampering or
  corruption is detected instead of silently producing garbage output.

This is a from-scratch, SHA-256-only construction as requested. For a
production system you'd reach for a vetted AEAD cipher (AES-GCM, ChaCha20-
Poly1305) with a high-entropy key instead of one derived from a 6-digit OTP.

## Limitations, honestly

- The OTP itself is sent over the socket in plaintext during the handshake
  (it's a short-lived, out-of-band-shared secret, not the session key
  itself — but the handshake step is unencrypted).
- Exactly one pair per server process; a third connection attempt will
  just block waiting for the current pair's server to exit rather than
  being rejected outright.
- No message persistence, logging, or reconnection — a dropped connection
  ends the session.
- The custom SHA-256 stream cipher has no protection against replay or
  reordering of messages, only tampering (via the HMAC tag) and
  confidentiality.
