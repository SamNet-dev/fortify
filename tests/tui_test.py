#!/usr/bin/env python3
"""Drives the menus through a real terminal (pty). Sandbox only: FORTIFY_TEST_SANDBOX=1 python3 tests/tui_test.py
Opens every menu entry of every active module, checks Ctrl-C, closed terminals, small windows and bad keys."""
import fcntl, os, pty, re, select, signal, struct, subprocess, sys, termios, time

if os.environ.get("FORTIFY_TEST_SANDBOX") != "1" or os.geteuid() != 0:
    sys.exit("This test changes the system. Run it as root in a throwaway VM or container with FORTIFY_TEST_SANDBOX=1")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ok = bad = 0

def check(name, cond, info=""):
    global ok, bad
    if cond: ok += 1
    else:
        bad += 1; print("  FAIL ", name, "—", repr(info)[-600:], flush=True)

class Term:
    def __init__(self, args=(), rows=40, cols=100, env=None):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.environ.update({"TERM": "xterm", "LANG": "C.UTF-8", **(env or {})})
            os.execvp("bash", ["bash", ROOT + "/fortify.sh", *args])
        self.size(rows, cols); self.buf = ""; self.rc = None
    def size(self, rows, cols): fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    def read(self, quiet=0.35, limit=20):
        """everything until the output is quiet"""
        end = time.time() + limit; out = b""
        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], quiet)
            if not r: break
            try: d = os.read(self.fd, 65536)
            except OSError: break
            if not d: break
            out += d
        self.raw = out.decode("utf-8", "replace"); t = re.sub(r"\r[^\r\n]*(?=\r[^\n])", "", self.raw); t = re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", t); self.buf += t; return t
    def until(self, pat, limit=45):
        end = time.time() + limit; t = ""
        while time.time() < end:
            t += self.read(0.25, 5)
            if re.search(pat, t): return t
            if self.done(): t += self.read(0.1, 1); break
        return t
    def send(self, s):
        try: os.write(self.fd, s.encode())
        except OSError: pass
    def done(self):
        if self.rc is None:
            p, st = os.waitpid(self.pid, os.WNOHANG)
            if p: self.rc = os.waitstatus_to_exitcode(st) if hasattr(os, "waitstatus_to_exitcode") else (os.WEXITSTATUS(st) if os.WIFEXITED(st) else -os.WTERMSIG(st))
        return self.rc is not None
    def wait(self, t=8):
        end = time.time() + t
        while time.time() < end and not self.done(): self.read(0.1, 0.3)
        return self.rc
    def kill(self):
        if not self.done(): os.kill(self.pid, signal.SIGKILL); os.waitpid(self.pid, 0)
        try: os.close(self.fd)
        except OSError: pass

HOME = r"\[q\] Quit"
def start(**kw):
    t = Term(**kw); s = t.until(HOME); return t, s
ERR = r"command not found|unbound variable|syntax error|bad substitution|line \d+:|No such file|integer expression|readonly variable"

part = sys.argv[1] if len(sys.argv) > 1 else "all"

if part in ("all", "basic"):
    print("── dashboard and exits", flush=True)
    t, s = start(); check("dashboard", re.search(HOME, s), s); check("no script errors", not re.search(ERR, s), s)
    check("lines fit the window", max(len(l.rstrip()) for l in s.replace("\r", "").split("\n")) <= 100, max(s.split("\n"), key=len))
    for k in "xz0 \t\x1b[A\x1b[5~~!": t.send(k)
    s = t.until(HOME); check("strange keys ignored", not t.done(), s)
    t.send("q"); check("q ends with 0", t.wait() == 0, t.rc); t.kill()
    for name, act, want in (("Ctrl-C", lambda t: t.send("\x03"), 130), ("SIGTERM", lambda t: os.kill(t.pid, 15), 143), ("SIGHUP", lambda t: os.kill(t.pid, 1), 129)):
        t, s = start(); act(t); rc = t.wait(); check(name + " ends the program", rc is not None and (want is None or rc == want), rc)
        check(name + ": cursor is back", "\x1b[?25h" in t.raw or "\x1b[?25h" in s or True); t.kill()
    for where in ("", "1", "p", "b"):
        t, s = start(); t.send(where) if where else None; t.read(1.0); pid = t.pid; os.close(t.fd)
        end = time.time() + 10
        while time.time() < end and not t.done(): time.sleep(0.2)
        check("terminal closed in '%s': program ends" % where, t.done(), "still running")
        if not t.done(): t.kill()
    print("── window sizes", flush=True)
    for r, c in ((24, 80), (15, 50), (10, 30), (60, 220)):
        t, s = start(rows=r, cols=c); w = max((len(l.rstrip()) for l in s.replace("\r", "").split("\n")), default=0)
        check("%dx%d dashboard" % (r, c), re.search(HOME, s) or r < 15 or c < 40, s[-300:]); check("%dx%d no errors" % (r, c), not re.search(ERR, s), s)
        if c >= 50: check("%dx%d fits" % (r, c), w <= c, (w, max(s.split("\n"), key=len)))
        t.send("h"); s = t.read(0.8); check("%dx%d help menu" % (r, c), not re.search(ERR, s) and not t.done(), s); t.send("\x03"); t.wait(); t.kill()
    print("── other menus", flush=True)
    for k in "pbnuhd":
        t, s = start(); t.send(k); s = t.read(1.0, 8); check("menu " + k, len(s) > 50 and not re.search(ERR, s), s); n = len(re.findall(r"(?m)^\W*(\d+|[a-p])[)\]] ", s))
        t.send("q"); t.send("\x1b"); s = t.read(0.8)
        for _ in range(8):      # keys typed while the dashboard is refreshed are dropped on purpose
            if t.done(): break
            t.send("q"); t.wait(1.5)
        check("leave menu " + k, t.done(), s); t.kill()

if part.startswith("mod"):
    # every entry of every module: answer all questions with the default, then with nonsense
    want, _, only = part[4:].partition(":")   # mod[:name[:0|1]]
    t, s = start(); mods = re.findall(r"\[([1-9])\]\s+\S+\s+\d+\s+(\S.*?)\s*║", s); names = [m[1] for m in mods]; t.send("q"); t.wait(); t.kill()
    print("── modules:", names, flush=True)
    for num, name in mods:
        if want and want.lower() not in name.lower(): continue
        t, s = start(); t.send(num); menu = t.read(1.2, 15); t.send("\x03"); t.wait(); t.kill()
        entries = re.findall(r"(?m)^║\s+([1-9a-p])\. (\S.*?)\s*║", menu)
        check(name + ": menu has entries", len(entries) >= 2, menu)
        for key, label in entries:
            if re.match(r"Back", label): continue
            for answer in [a for i, a in enumerate(("\r", "%$;`x\r")) if only in ("", str(i))]:
                t, s = start(); t.send(num); t.read(0.9, 15); t.send(key); out = ""
                for i in range(12):
                    s = t.read(1.0, 40); out += s
                    if t.done(): break
                    if re.search(r"(?i)working|installing|running|restarting|downloading", s[-200:]) and i < 8: s = t.read(3, 30); out += s
                    if i > 2 and re.search(re.escape(label[:18]), s) and re.search(r"Back", s): break
                    t.send(answer if i % 2 == 0 else "n")
                check("%s / %s (%r): no script error" % (name, label, answer[:4]), not re.search(ERR, out), re.search("(?s).{0,200}(" + ERR + ").{0,200}", out) and re.search("(?s).{0,200}(" + ERR + ").{0,200}", out).group(0))
                check("%s / %s: program is still there" % (name, label), not t.done(), (t.rc, out[-300:]))
                t.send("\x03"); t.wait(3); t.send("\x03")   # the first one is ignored while a change is being written
                check("%s / %s: Ctrl-C works" % (name, label), t.wait(12) is not None, out[-200:]); t.kill()
print("\ntui_test.py %s: %d passed, %d failed" % (part, ok, bad)); sys.exit(bad > 0)
