#!/usr/bin/env python3
"""End-to-end pseudo-terminal test for the real password prompt.

This test is optional; the mandatory suite is C-only. It verifies that the
hidden password input works through a pty, that the password is not echoed,
and that a paused session resumes to the same mnemonic.
"""

import fcntl
import os
import pty
import select
import shutil
import subprocess
import tempfile
import termios
import time

APP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bip39-dice")
PASSWORD = "correct horse battery staple"
EXPECTED = "acoustic panel stereo ripple clinic mistake expand crane winner mind magnet script"
ROUNDS = [
    "1 2 3 4 5",
    "6 1 2 3 4",
    "5 6 1 2 3",
    "4 5 6 1 2",
    "3 4 5 6 1",
    "2 3 4 5 6",
    "1 1 2 2 3",
    "3 4 4 5 5",
    "6 6 1 1 2",
    "2 3 3 4 4",
    "5 5 6 6 1",
    "1 2 2 3 3",
    "4 4 5 5 6",
    "6 1 1 2 2",
    "3 3 4 4 5",
    "5 6 6 1 1",
]


class PtySession:
    def __init__(self):
        self.master, slave = pty.openpty()

        def make_controlling_terminal():
            # The password prompt opens /dev/tty, so the pty must be the
            # child's controlling terminal rather than the test runner's.
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

        self.proc = subprocess.Popen(
            [APP],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            preexec_fn=make_controlling_terminal,
            close_fds=True,
        )
        os.close(slave)
        self.buffer = b""
        self.output = b""

    def read_until(self, needle, timeout=10):
        encoded = needle.encode()
        deadline = time.time() + timeout
        while encoded not in self.buffer:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError(
                    f"timeout waiting for {needle!r}; output={self.output[-2000:]!r}"
                )
            ready, _, _ = select.select([self.master], [], [], remaining)
            if not ready:
                raise TimeoutError(
                    f"timeout waiting for {needle!r}; output={self.output[-2000:]!r}"
                )
            data = os.read(self.master, 4096)
            if not data:
                raise EOFError(f"EOF waiting for {needle!r}; output={self.output[-2000:]!r}")
            self.buffer += data
            self.output += data
        index = self.buffer.find(encoded)
        self.buffer = self.buffer[index + len(encoded) :]

    def send(self, text):
        os.write(self.master, text.encode())

    def finish(self):
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            raise
        while True:
            ready, _, _ = select.select([self.master], [], [], 0.2)
            if not ready:
                break
            try:
                data = os.read(self.master, 4096)
            except OSError:
                break
            if not data:
                break
            self.output += data
        os.close(self.master)


def first_run(session, progress_path):
    session.read_until("Select [1-4]:")
    session.send("1\n")
    session.read_until("Select [1-2]:")
    session.send("1\n")
    for index, line in enumerate(ROUNDS[:4], start=1):
        session.read_until(f"Round {index}/16 > ")
        session.send(line + "\n")
    session.read_until("Round 5/16 > ")
    session.send("p\n")
    session.read_until("Encryption password (required, min 12 characters): ")
    session.send(PASSWORD + "\n")
    session.read_until("Confirm password: ")
    session.send(PASSWORD + "\n")
    session.read_until("Progress file path: ")
    session.send(progress_path + "\n")
    session.read_until("Wrote encrypted progress file")
    session.finish()


def second_run(session, progress_path):
    session.read_until("Select [1-4]:")
    session.send("2\n")
    session.read_until("Progress file path: ")
    session.send(progress_path + "\n")
    session.read_until("Progress file password: ")
    session.send(PASSWORD + "\n")
    session.read_until("Delete the encrypted progress file now? [y/N] ")
    session.send("n\n")
    for index, line in enumerate(ROUNDS[4:], start=5):
        session.read_until(f"Round {index}/16 > ")
        session.send(line + "\n")
    session.read_until("Select [1-5]:")
    session.send("1\n")
    session.read_until("Write the mnemonic to stdout?")
    session.read_until("[y/N] ")
    session.send("y\n")
    session.read_until("Mnemonic written to stdout.")
    session.read_until("Select [1-5]:")
    session.send("5\n")
    session.finish()
    return session.output.decode("utf-8", "replace")


def main():
    if not os.path.exists(APP):
        print(f"{APP} not found; run make first")
        return 1

    workdir = tempfile.mkdtemp(prefix="bip39-pty-")
    progress_path = os.path.join(workdir, "progress.bin")
    try:
        first_run(PtySession(), progress_path)
        if not os.path.exists(progress_path):
            print("progress file was not created")
            return 1

        output = second_run(PtySession(), progress_path)
        if PASSWORD in output:
            print("password was echoed to the terminal")
            return 1
        if EXPECTED not in output:
            print("expected mnemonic was not printed")
            print(output[-2000:])
            return 1
        print("PASS pty pause/resume")
        return 0
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
