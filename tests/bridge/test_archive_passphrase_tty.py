"""The archive passphrase at a terminal (phase2-spec 2.4; crypto review
checklist item 5; 14.3 #35): lc_state_tool's Tty and pp_read under a pty.

The state tool's heredoc is loaded as a module (lifecycle_fakes'
load_state_tool) before each pty.fork, so the child runs the real reader on
the pty as its controlling terminal. Each test drives the prompts from the
parent side and reads what the terminal showed: echo stays off after a stop
(Ctrl-Z) and resume, and the prompt starts over; SIGQUIT puts echo back;
the generated passphrase's lines are erased by the rows they took at the
terminal's width; a terminal on fd 4 without a controlling terminal is
M-AR-PASSPHRASE-NEEDED, not an OSError. No sleeps: every wait is a select
on the pty with an overall deadline.

A signal is sent only once the reader is asleep, waiting for the line, as
it is when a person presses Ctrl-Z or Ctrl-\\ at the prompt. A signal sent
the instant the prompt shows can land between the prompt's write and the
wait: CPython's C handler only notes it, and a reader blocked in read(2)
ran the Python handler at the next line typed (seen on CI under coverage).
A failed test leaves no child, grandchild or pty behind.
"""

from __future__ import annotations

import fcntl
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "tests"))

from lifecycle_fakes import load_state_tool  # noqa: E402

pytestmark = [pytest.mark.timeout(60),
              pytest.mark.skipif(not hasattr(os, "fork"), reason="needs a pty")]
TOOL = load_state_tool()
SECRET = b"typed-secret-passphrase"
OPEN = []


def asleep(pid):
    """Whether PID sleeps interruptibly (state S), as the reader does while
    it waits for the line: a signal then interrupts the wait and its Python
    handler runs at once. None when that cannot be told. Linux: the state
    in /proc/PID/stat. Elsewhere: ps(1)'s state, S or I (idle)."""
    try:
        with open("/proc/%d/stat" % pid, "rb") as f:
            return f.read().rpartition(b")")[2].split()[:1] == [b"S"]
    except OSError:
        pass
    try:
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)],
                               capture_output=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return state[:1] in (b"S", b"I") if state else None


@pytest.fixture(autouse=True)
def reap_ptys():
    """A failing test kills its child (and the child's own children) and
    closes the pty, so nothing is left behind for the next test."""
    yield
    while OPEN:
        OPEN.pop().kill()


class Pty:
    """The parent side of pty.fork(): wait for text, write, signal."""

    def __init__(self, child, cols=80):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            code = 0
            try:
                fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, cols, 0, 0))
                child()
            except BaseException as e:  # noqa: BLE001 - reported to the parent
                os.write(1, ("CHILD-ERROR %r\n" % (e,)).encode())
                code = 3
            os._exit(code)
        self.out = b""
        self.status = None
        self.others = []
        OPEN.append(self)

    def pump(self, until=None, deadline=20.0):
        end = time.monotonic() + deadline
        while time.monotonic() < end:
            if until is not None and until(self.out):
                return True
            r, _, _ = select.select([self.fd], [], [], 0.05)
            if r:
                try:
                    chunk = os.read(self.fd, 4096)
                except OSError:
                    chunk = b""
                if not chunk:
                    break
                self.out += chunk
            if self.status is None:
                done, st = os.waitpid(self.pid, os.WNOHANG)
                if done:
                    self.status = st
        return until is None or until(self.out)

    def wait_for(self, text, count=1, deadline=20.0):
        assert self.pump(lambda o: o.count(text) >= count, deadline), self.out
        return self.out

    def wait_asleep(self, pid):
        """Pump until PID (this child or one of its own) sleeps."""
        assert self.pump(lambda o: asleep(pid) is not False), (
            "%d never seen asleep" % pid, self.out)

    def send(self, data):
        os.write(self.fd, data)

    def finish(self):
        self.pump(lambda o: self.status is not None)
        self.kill()
        return self.out

    def kill(self):
        """SIGKILL to the child, its process group and OTHERS (pids it
        reported) unless it has exited; then reap it and close the pty."""
        if self.fd is None:
            return
        if self.status is None:
            for kill, pid in [(os.killpg, self.pid), (os.kill, self.pid)] + [
                    (os.kill, p) for p in self.others]:
                try:
                    kill(pid, signal.SIGKILL)
                except OSError:
                    pass
            _, self.status = os.waitpid(self.pid, 0)
        os.close(self.fd)
        self.fd = None
        if self in OPEN:
            OPEN.remove(self)


def echo_on(fd):
    return bool(termios.tcgetattr(fd)[3] & termios.ECHO)


def say(text):
    """The child's output, on the pty itself (pytest's capture replaced
    sys.stdout before the fork)."""
    os.write(1, (text + "\n").encode())


def test_a_stop_and_resume_keeps_echo_off_and_asks_again():
    """Ctrl-Z at the prompt, then fg: echo is turned off again before the
    next byte is read, the handler is back and the prompt starts over; the
    passphrase typed afterwards never appears on the terminal."""
    def child():
        t = TOOL.Tty()
        line = t.ask("P1: ")
        say("READ=%s ECHO=%d HANDLER=%d" % (line.decode(), echo_on(t.fd),
                                           signal.getsignal(signal.SIGTSTP) == t.on_signal))
        t.close()
    p = Pty(child)
    p.wait_for(b"P1: ")
    p.wait_asleep(p.pid)
    os.kill(p.pid, signal.SIGTSTP)
    p.wait_for(b"P1: ", 2)  # asked again after the resume
    p.send(SECRET + b"\n")
    out = p.finish()
    assert b"READ=%s ECHO=0 HANDLER=1" % SECRET in out, out
    assert out.count(SECRET) == 1, out  # only in READ=, never echoed
    assert os.waitstatus_to_exitcode(p.status) == 0


def grandchild_prompt(p):
    """The pid of the grandchild once its prompt shows: its "GC=" line and
    its "Q: " can reach the pty in either order."""
    assert p.pump(lambda o: re.search(rb"GC=\d+\r?\n", o) and b"Q: " in o), p.out
    gc = int(re.search(rb"GC=(\d+)\r?\n", p.out).group(1))
    p.others.append(gc)
    return gc


def end_child(make=None):
    """The child of the end-signal tests: a grandchild prompts (on the
    same terminal, in the same process group) and the child reports the
    terminal's echo and how the grandchild ended once it has."""
    def child():
        gc = os.fork()
        if gc == 0:
            TOOL.ar_setrlimit()
            t = (make or TOOL.Tty)()
            t.ask("Q: ")
            os._exit(0)
        say("GC=%d" % gc)
        _, st = os.waitpid(gc, 0)
        say("ECHO-AFTER=%d SIGNALED=%d SIG=%d" % (
            echo_on(0), os.WIFSIGNALED(st), os.WTERMSIG(st) if os.WIFSIGNALED(st) else 0))
    return child


@pytest.mark.parametrize("sig", [signal.SIGQUIT, signal.SIGTERM, signal.SIGINT, signal.SIGHUP])
def test_an_end_signal_at_the_prompt_turns_echo_back_on(sig):
    """Ctrl-\\ (and SIGTERM, SIGINT, SIGHUP) ends the reader with the
    terminal as it was (2.4: echo restored on every exit path), by that
    signal's default action; RLIMIT_CORE 0 keeps SIGQUIT's from writing a
    core."""
    p = Pty(end_child())
    gc = grandchild_prompt(p)
    p.wait_asleep(gc)
    os.kill(gc, sig)
    out = p.finish()
    assert b"ECHO-AFTER=1 SIGNALED=1 SIG=%d" % sig in out, out


def held(sig, make=None):
    """A Tty factory that holds SIG back the way the race did: with
    SA_RESTART (siginterrupt False) the C handler notes the signal and a
    read(2) of the terminal goes on, so the Python handler waits as it did
    for a signal that landed between the prompt's write and the read."""
    def factory():
        t = (make or TOOL.Tty)()
        signal.siginterrupt(sig, False)
        return t
    return factory


def test_a_held_back_stop_signal_still_asks_again():
    """Ctrl-Z whose Python handler the blocking read would hold back: the
    reader waits for the line in steps of at most 0.25 s, so the handler
    runs and the prompt starts over without a key typed (before v0.2.1 it
    waited for the next line)."""
    def child():
        t = held(signal.SIGTSTP)()
        line = t.ask("P1: ")
        say("READ=%s ECHO=%d" % (line.decode(), echo_on(t.fd)))
        t.close()
    p = Pty(child)
    p.wait_for(b"P1: ")
    p.wait_asleep(p.pid)
    os.kill(p.pid, signal.SIGTSTP)
    p.wait_for(b"P1: ", 2, deadline=5.0)
    p.send(SECRET + b"\n")
    out = p.finish()
    assert b"READ=%s ECHO=0" % SECRET in out, out
    assert out.count(SECRET) == 1, out


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGQUIT])
def test_a_held_back_end_signal_still_ends_the_reader_with_echo_on(sig):
    """SIGTERM or Ctrl-\\ whose Python handler the blocking read would hold
    back ends the reader within its 0.25 s step, with echo back on."""
    p = Pty(end_child(held(sig)))
    gc = grandchild_prompt(p)
    p.wait_asleep(gc)
    os.kill(gc, sig)
    assert p.pump(lambda o: b"ECHO-AFTER=" in o, deadline=5.0), p.out
    assert b"ECHO-AFTER=1 SIGNALED=1 SIG=%d" % sig in p.finish()


def test_a_signal_just_after_echo_is_turned_off_turns_it_back_on():
    """Tty() installs its handlers before it turns echo off: a SIGTERM the
    moment echo is off ends the reader with echo back on (before v0.2.1 a
    signal there left the terminal at -echo)."""
    class Late(TOOL.Tty):
        def echo_off(self):
            TOOL.Tty.echo_off(self)
            os.kill(os.getpid(), signal.SIGTERM)
    out = Pty(end_child(Late)).finish()
    assert b"ECHO-AFTER=1 SIGNALED=1 SIG=%d" % signal.SIGTERM in out, out


def test_a_prompt_in_a_background_job_stops_it_and_asks_again_in_the_foreground():
    """A prompt from a background job of the terminal's session stops the
    job at once with SIGTTIN, as a read of the terminal does (the 0.25 s
    wait is only for the foreground: select does no job-control check).
    Brought to the foreground and continued, it turns echo off again and
    asks again; the line typed then is never echoed. The job is a real
    stop and continue: its process group, unlike the pty child's, is not
    orphaned."""
    def child():
        gc = os.fork()
        if gc == 0:
            os.setpgid(0, 0)
            t = TOOL.Tty()
            line = t.ask("B: ")
            say("READ=%s ECHO=%d" % (line.decode(), echo_on(t.fd)))
            t.close()
            os._exit(0)
        try:
            os.setpgid(gc, gc)
        except OSError:
            pass
        say("GC=%d" % gc)
        _, st = os.waitpid(gc, os.WUNTRACED)
        say("STOPPED=%d SIG=%d" % (os.WIFSTOPPED(st), os.WSTOPSIG(st) if os.WIFSTOPPED(st) else 0))
        signal.signal(signal.SIGTTOU, signal.SIG_IGN)
        os.tcsetpgrp(0, gc)  # fg
        os.kill(gc, signal.SIGCONT)
        _, st = os.waitpid(gc, 0)
        os.tcsetpgrp(0, os.getpgrp())
        say("GC-EXIT=%d" % os.waitstatus_to_exitcode(st))
    p = Pty(child)
    assert p.pump(lambda o: re.search(rb"GC=\d+\r?\n", o)), p.out
    p.others.append(int(re.search(rb"GC=(\d+)\r?\n", p.out).group(1)))
    p.wait_for(b"STOPPED=", deadline=5.0)
    assert b"STOPPED=1 SIG=%d" % signal.SIGTTIN in p.out, p.out
    p.wait_for(b"B: ", 2)
    p.wait_asleep(p.others[0])
    p.send(SECRET + b"\n")
    out = p.finish()
    assert b"READ=%s ECHO=0" % SECRET in out, out
    assert out.count(SECRET) == 1, out
    assert b"GC-EXIT=0" in out, out


@pytest.mark.parametrize("cols,rows", [(80, 4), (200, 3)])
def test_the_generated_passphrase_is_erased_by_the_rows_it_took(cols, rows):
    """Enter at the export prompt generates one; its three lines take four
    rows on an 80-column terminal (the middle one is 91 characters) and are
    erased by exactly that many; typed back, it is the passphrase."""
    def child():
        got = TOOL.pp_read(0, True, {"project": "lab", "hostname": "h"})
        say("GOT=%s" % got.decode())
    p = Pty(child, cols=cols)
    p.wait_for(b"Enter generates one): ")
    p.send(b"\n")
    out = p.wait_for(b"Press Enter to continue.")
    gen = re.search(rb"Your archive passphrase: ([a-z2-7-]{29})", out).group(1)
    p.send(b"\n")
    out = p.wait_for(b"Type it back: ")
    assert b"\r\x1b[%dA\x1b[J" % rows in out, out
    p.send(gen.upper().replace(b"-", b" ") + b"\n")  # rule 4: capitals and spaces too
    out = p.finish()
    assert b"GOT=" + gen in out, out


@pytest.mark.parametrize("lines,cols,rows", [
    (["x" * 54, "x" * 91, "x" * 24], 80, 4), (["x" * 80], 80, 1), (["x" * 81], 80, 2),
    ([""], 80, 1), (["x" * 54, "x" * 91, "x" * 24], 0, 4)])
def test_pp_rows(lines, cols, rows):
    assert TOOL.pp_rows(lines, cols) == rows


def test_a_terminal_without_a_controlling_terminal_is_passphrase_needed():
    """fd 4 a terminal, /dev/tty unopenable (no controlling terminal): the
    refusal of 2.4, never an OSError the hook reduces to its type name."""
    master, slave = os.openpty()
    code = r"""
import sys
sys.path.insert(0, %r)
from lifecycle_fakes import load_state_tool
t = load_state_tool()
fd = int(sys.argv[1])
assert t.os.isatty(fd)
try:
    t.pp_read(fd, False, {"file": "x.sigrift-archive"})
except t.PassRefused as e:
    print("REFUSED", e.code, e.why)
    try:
        t.pp_refuse(e, {}, False)
    except SystemExit as x:
        print("EXIT", x.code)
""" % str(Path(__file__).resolve().parents[2] / "scripts" / "tests")
    try:
        r = subprocess.run([sys.executable, "-I", "-c", code, str(slave)], pass_fds=(slave,),
                           capture_output=True, text=True, timeout=30, start_new_session=True)
    finally:
        os.close(slave)
        os.close(master)
    assert "REFUSED NEEDED notty" in r.stdout and "EXIT 3" in r.stdout, (r.stdout, r.stderr)
    assert "this process has no controlling terminal (/dev/tty) to ask on" in r.stderr
    assert r.stderr.rstrip().endswith("Nothing was changed.")
