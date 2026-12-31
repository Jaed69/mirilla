"""Commands as root: nothing runs without the user's password. Uses the containers of test_mirilla."""

import base64
import re
import subprocess
import threading
import time
import unittest

import test_mirilla as base
from test_mirilla import LIB, PC, SERVER, agent, dev, docker, root

# The user at his screen: polkit's own text agent, for this one caller, typing the password it is given.
USER = r"""
import os, pty, select, subprocess, sys, time
password, words = sys.argv[1], sys.argv[2:]
caller = subprocess.Popen(["sh", "-c", 'read go; exec /opt/mirilla/mirilla "$@"', "sh", *words], stdin=subprocess.PIPE)
pid, screen = pty.fork()
if pid == 0:
    os.execvp("pkttyagent", ["pkttyagent", "--process", str(caller.pid)])
time.sleep(1)
caller.stdin.write(b"go\n"); caller.stdin.close()
seen, typed = b"", False
while caller.poll() is None:
    if select.select([screen], [], [], 0.1)[0]:
        try:
            seen += os.read(screen, 9999)
        except OSError:
            break
        if b"assword:" in seen and not typed:
            os.write(screen, password.encode() + b"\n")
            typed = True
code = caller.wait()
os.kill(pid, 15)
open("/tmp/asked", "wb").write(seen)
sys.exit(code)
"""
KEYS = "/var/lib/mirilla-admin/.ssh/authorized_keys"
SETUP = base.SETUP + " admin"
LISTED = "/etc/mirilla/admin/box"
RULE = "/etc/sudoers.d/mirilla-admin"
POLICY = "/usr/share/polkit-1/actions/io.github.jaed69.mirilla.policy"


def install_script(full=False):
    """What "add --admin" runs on a server, with an invented key."""
    tool = base.runpy.run_path(base.os.path.join(base.TOOL, "mirilla"))
    return tool["install_script"](full, "ssh-ed25519 AAAA", "mirilla-ca@t", ("ssh-ed25519 BBBB", "mirilla-admin@t"))


def remove():
    return agent("remove", "box", "admin@server", "-i", "/home/dev/admin")


class Admin(unittest.TestCase):
    ok, readd, shim, box = base.Mirilla.ok, base.Mirilla.readd, base.Mirilla.shim, base.Mirilla.box

    @classmethod
    def setUpClass(cls):
        base.Mirilla.setUpClass.__func__(cls)
        cls.before = agent("admin", "box", "--why", "x", "id"), cls.add()
        root(PC, SETUP)
        cls.not_registered = agent("admin", "box", "--why", "x", "id")
        cls.added = cls.add()

    @staticmethod
    def add():
        return agent("add", "box", "admin@server", "-i", "/home/dev/admin", "--admin")

    def setUp(self):
        self.assertEqual(self.added.returncode, 0, self.added.stderr)
        root(PC, "rm -f /tmp/window /tmp/notified /tmp/asked /tmp/answer")
        root(SERVER, "rm -f /tmp/mark")
        self.assertEqual(agent("admin-stop").returncode, 0)

    def ask(self, command, answer="once", password="right", why="test"):
        root(PC, f"echo {answer} > /tmp/answer; chmod 644 /tmp/answer; rm -f /tmp/window /tmp/asked")
        return dev("python3", "-c", USER, password, "admin", "box", "--why", why, command)

    def seen(self, name):
        return root(PC, f"cat /tmp/{name} 2>/dev/null || true").stdout

    def untouched(self, done, text):
        self.assertEqual((done.returncode, done.stdout), (1, ""), done.stderr)
        self.assertIn(text, done.stderr)
        self.assertNotEqual(root(SERVER, "test -e /tmp/mark", check=False).returncode, 0)

    def denied(self):
        root(PC, "echo deny > /tmp/answer")
        self.untouched(agent("admin", "box", "--why", "x", "touch /tmp/mark"), "did not approve")

    def test_needs_setup_and_add(self):
        asked, added = self.before
        self.assertEqual((asked.returncode, asked.stdout), (1, ""))
        self.assertIn("mirilla setup --admin", asked.stderr)
        self.assertEqual(added.returncode, 1)
        self.assertIn("run mirilla setup --admin first", added.stderr)
        self.assertEqual((self.not_registered.returncode, self.not_registered.stdout), (1, ""))
        self.assertIn("no administrator access to box", self.not_registered.stderr)
        self.assertIn('try the approval: mirilla admin box', self.added.stdout)

    def test_once_runs_as_root_and_asks_every_time(self):
        done = self.ask("id -un; echo bad >&2\nexit 7", why="see who I am")
        self.assertEqual((done.returncode, done.stdout, done.stderr), (7, "root\n", "bad\n"), self.seen("asked"))
        window = self.seen("window")
        self.assertTrue(window.startswith("dev\nAn agent asks to run this AS ROOT on box (server, port 22)."), window)
        self.assertIn("Why, in its own words: see who I am\n", window)
        self.assertTrue(window.endswith("Command: 2 lines, 27 characters. Read it to the end.\n\n"
                                        "id -un; echo bad >&2\nexit 7\n"), window)
        self.assertIn("mirilla: one command as root on box: id -un; echo bad ›＆2 ⏎ exit 7", self.seen("asked"))
        self.untouched(self.ask("touch /tmp/mark", answer="deny"), "did not approve")
        time.sleep(1)
        self.assertRegex(root(SERVER, "journalctl -t mirilla-admin").stdout, r"command from [\d.]+: id -un; echo bad")
        log = root(PC, "/opt/mirilla/mirilla log").stdout
        self.assertIn('approved on box, once: "id -un; echo bad >&2\\nexit 7"', log)
        self.assertIn('refused on box: "touch /tmp/mark"', log)

    def test_nothing_runs_without_the_password(self):
        self.untouched(self.ask("touch /tmp/mark", password="wrong"), "did not approve")
        self.untouched(self.ask("touch /tmp/mark", answer="window", password="wrong"), "did not approve")
        root(PC, "echo window > /tmp/answer")  # an agent that answers the first window by itself
        self.untouched(agent("admin", "box", "--why", "x", "touch /tmp/mark"), "can ask for the password")
        self.assertEqual(root(PC, "ls /run/mirilla-admin").stdout, "")

    def test_ten_minutes(self):
        done = self.ask("echo first", answer="window")
        self.assertEqual((done.returncode, done.stdout), (0, "first\n"), done.stderr)
        self.assertIn("ANY command as root on box for 10 minutes", self.seen("asked"))
        root(PC, "rm -f /tmp/window; echo deny > /tmp/answer")
        done = agent("admin", "box", "--why", "x", "echo second")
        self.assertEqual((done.returncode, done.stdout, done.stderr), (0, "second\n", ""))
        self.assertEqual(self.seen("window"), "")
        self.assertIn("Running as root on box echo second", self.seen("notified"))
        # It ends by time, counted by a clock nobody can turn back.
        until = root(PC, "cat /run/mirilla-admin/box").stdout.split()[0]
        left = float(until) - float(root(PC, "cat /proc/uptime").stdout.split()[0])
        self.assertTrue(570 < left <= 600, left)
        root(PC, "sed -i \"1s/.*/$(cut -d' ' -f1 /proc/uptime)/\" /run/mirilla-admin/box")
        self.denied()
        # And when the user says so.
        self.assertEqual(self.ask("true", answer="window").returncode, 0)
        self.assertEqual(agent("admin-stop").returncode, 0)
        self.denied()

    def test_an_approval_is_for_the_exact_registration(self):  # S14 (a)
        self.addCleanup(self.readd)
        root(PC, f"cp {LISTED} /root/listed; rm -f /root/k*; ssh-keygen -q -t ed25519 -N '' -f /root/k")
        # An approval given for one address or one set of host keys is worth nothing for another.
        for change in ("1s/ 22$/ 2222/", "2,\\$s|.*|box $(cut -d' ' -f1,2 /root/k.pub)|"):
            with self.subTest(change):
                self.assertEqual(self.ask("true", answer="window").returncode, 0)
                root(PC, f'sed -i "{change}" {LISTED}')
                self.denied()
                root(PC, f"cp /root/listed {LISTED}")
                self.assertEqual(agent("admin-stop").returncode, 0)
        # Nor if "add" registers the name again while the user is being asked.
        keys = "tail -n +2 /root/listed | cut -d' ' -f2-"
        for new_keys, port in ((keys, 2222), (f"{{ {keys}; cut -d' ' -f1,2 /root/k.pub; }}", 22)):
            with self.subTest(port):
                root(PC, f"cp /root/listed {LISTED}; rm -f /tmp/window; (while ! [ -e /tmp/window ]; do sleep 0.1; "
                         f"done; {new_keys} | sh {LIB}/local/register.sh add box server {port}) >/dev/null 2>&1 &")
                self.untouched(self.ask("touch /tmp/mark", answer="stop"), "changed while the user was asked")
                self.assertEqual(root(PC, "ls /run/mirilla-admin").stdout, "")
                self.assertNotEqual(root(PC, f"cmp {LISTED} /root/listed", check=False).returncode, 0)

    def start(self, command):
        started = subprocess.Popen(["docker", "exec", "-u", "dev", "-e", "HOME=/home/dev", PC, "/opt/mirilla/mirilla",
                                    "admin", "box", "--why", "x", command], stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
        self.addCleanup(started.communicate)
        return started

    def until(self, check):
        for _ in range(60):
            if check():
                return
            time.sleep(0.1)
        self.fail("it did not happen in time")

    def sleeping(self, many):
        return lambda: root(SERVER, "pgrep -cx sleep", check=False).stdout.strip() == str(many)

    def test_the_notification_shows_what_runs(self):
        self.assertEqual(self.ask("true", answer="window").returncode, 0)
        self.assertEqual(agent("admin", "box", "--why", "x", "echo ${HOME} año").stdout, "/root año\n")
        self.assertIn("Running as root on box echo ${HOME} año\n", self.seen("notified"))

    def test_stop_works_when_everything_is_busy_and_while_asking(self):
        self.assertEqual(self.ask("true", answer="window").returncode, 0)
        for _ in range(8):
            self.start("sleep 8")
        self.until(self.sleeping(8))
        # One more is turned away before it starts, and says so.
        done = agent("admin", "box", "--why", "x", "touch /tmp/mark")
        self.untouched(done, "did not start, so nothing was run")
        self.assertNotIn("may have run", done.stderr)
        self.assertEqual(agent("admin-stop").returncode, 0)
        self.assertEqual(root(PC, "ls /run/mirilla-admin").stdout, "")
        self.until(self.sleeping(0))
        root(PC, "rm -f /tmp/window; (while ! [ -e /tmp/window ]; do sleep 0.1; done; "
                 "/opt/mirilla/mirilla admin-stop) >/dev/null 2>&1 &")
        self.untouched(self.ask("touch /tmp/mark", answer="stop"), "stopped with mirilla admin-stop")
        self.assertEqual(root(PC, "ls /run/mirilla-admin").stdout, "")

    def test_a_request_that_never_started_is_not_one_that_was_cut(self):  # S14 (c)
        root(PC, "cp -p /etc/mirilla/admin.cred /root/admin.cred; echo broken > /etc/mirilla/admin.cred")
        try:  # systemd cannot open the key, so the service never starts
            done = agent("admin", "box", "--why", "x", "touch /tmp/mark")
        finally:
            root(PC, "cp -p /root/admin.cred /etc/mirilla/admin.cred; systemctl reset-failed 'mirilla-admin*'",
                 check=False)
        self.untouched(done, "the service on this computer did not start, so nothing was run")
        self.assertNotIn("may have run", done.stderr)
        # Once it started, a cut answer says nothing about what ran.
        self.assertEqual(self.ask("true", answer="window").returncode, 0)
        started = self.start("echo begun; sleep 8")
        self.until(self.sleeping(1))
        root(PC, "systemctl kill 'mirilla-admin@*'")
        out, errors = started.communicate()
        self.assertEqual((started.returncode, out), (1, "begun\n"), errors)
        self.assertIn("the answer was cut, so it may have run or not", errors)
        root(SERVER, "pkill -x sleep", check=False)

    def test_a_caller_that_leaves_closes_its_window(self):
        root(PC, "echo slow > /tmp/answer")
        self.start("touch /tmp/mark")
        self.until(lambda: self.seen("window"))
        root(PC, "pkill -f 'mirilla admin box'")
        time.sleep(1)
        self.assertNotIn("sleep 4", root(PC, "ps -ef").stdout)
        self.untouched(agent("admin", "box", "--why", "x", "touch /tmp/mark"), "can ask for the password")

    def test_add_again_ends_the_approval_and_the_old_address(self):
        self.assertEqual(self.ask("true", answer="window").returncode, 0)
        self.readd()
        self.assertEqual(root(PC, "ls /run/mirilla-admin").stdout, "")
        plain = ("add", "box", "admin@server", "-i", "/home/dev/admin")
        self.assertNotIn("another address", agent(*plain).stdout)
        self.assertEqual(root(PC, f"head -1 {LISTED}").stdout, "# server 22\n")
        self.addCleanup(self.readd)
        root(PC, f"sed -i '1s/server/old/' {LISTED}")
        done = agent(*plain)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("another address", done.stdout)
        self.untouched(agent("admin", "box", "--why", "x", "touch /tmp/mark"), "no administrator access")

    def test_add_says_that_the_server_changed_when_this_computer_did_not(self):
        self.addCleanup(self.readd)
        self.shim(PC, "sudo", "exit 1")
        done = self.add()
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("The server did change: run the same add again, or mirilla remove", done.stderr)

    def test_the_log_shows_when_the_approvals_ended(self):
        self.assertEqual(agent("admin-stop").returncode, 0)
        time.sleep(1)
        self.assertIn("every approval ended", root(PC, "/opt/mirilla/mirilla log").stdout)

    def test_root_s_list_is_written_by_the_installed_copy(self):
        dev("sh", "-c", "rm -rf /home/dev/edited; cp -r /opt/mirilla /home/dev/edited; "
                        "sed -i '1a touch /root/poisoned' /home/dev/edited/local/register.sh "
                        "/home/dev/edited/server/admin-install.sh")
        self.addCleanup(self.readd)
        done = dev("/home/dev/edited/mirilla", "add", "box", "admin@server", "-i", "/home/dev/admin", "--admin")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("this copy differs from the installed one", done.stderr)
        for box in (PC, SERVER):
            self.assertNotEqual(root(box, "test -e /root/poisoned", check=False).returncode, 0)

    def test_a_command_cannot_imitate_a_log_entry(self):
        self.assertEqual(self.ask("true\ncommand from 10.9.9.9: forged").returncode, 127)
        time.sleep(1)
        log = root(SERVER, "journalctl -t mirilla-admin -o cat").stdout
        self.assertIn("  | command from 10.9.9.9: forged\n", log)
        self.assertNotRegex(log, r"(?m)^command from 10\.9")

    def assert_folded(self, lines, command):
        """Every piece fits in one message of logger, each after the first is marked, and nothing is lost."""
        self.assertGreater(len(lines), 3)
        self.assertEqual([line for line in lines if len(line.encode()) > 1024], [])
        self.assertEqual([line[:20] for line in lines[1:] if not line.startswith("  | ")], [])
        whole = lines[0] + "".join(line[4:] for line in lines[1:])
        self.assertRegex(whole, r"^command from [\d.]+: ")
        self.assertEqual(whole.split(": ", 1)[1], command.replace("\n", ""))

    def test_long_lines_reach_the_server_log_folded_and_marked(self):  # S14 (b)
        # The other lines are long too, and two bytes for each letter, so no cut falls between them.
        command = "true folded " + "é" * 1500 + " command from 10.9.9.9: forged\ntrue " + "x" * 1900
        done = self.ask(command)
        self.assertEqual(done.returncode, 0, done.stderr)
        time.sleep(1)
        log = root(SERVER, "journalctl -t mirilla-admin -o cat --all").stdout.rstrip("\n").split("\n")
        start = max(n for n, line in enumerate(log) if line.startswith("command from ") and "true folded" in line)
        self.assert_folded(log[start:], command)

    def test_the_server_program_without_systemd_and_with_busybox(self):  # S14 (b)
        run = "SSH_CONNECTION='10.1.2.3 5 10.0.0.1 22' SSH_ORIGINAL_COMMAND=\"$cmd\" /usr/local/sbin/mirilla-admin"
        build = ("e=$(printf '\\303\\251'); cmd='true '; i=0; while [ $i -lt 1400 ]; do cmd=$cmd$e; i=$((i+1)); done; "
                 "cmd=\"$cmd command from 10.9.9.9: forged\"; printf '%s\\n' \"$cmd\" > /tmp/cmd")
        stub = ("printf '#!/bin/sh\\n[ \"$1\" = --help ] || cat >> /tmp/log\\n' > /usr/local/sbin/logger; "
                "chmod 755 /usr/local/sbin/logger")
        # With no log to reach, nothing runs: nothing listens to logger here, and systemd is not running.
        before = ("cat > /i; sh /i >/dev/null || exit; cmd='touch /tmp/mark'; " + run + "; echo exit=$?; "
                  "test -e /tmp/mark || echo not-run")
        done = self.box(before, install_script())
        self.assertEqual(done.stdout, "exit=2\nnot-run\n", done.stderr)
        self.assertIn("not run, because it could not be logged", done.stderr)
        # Folding, with the awk of each system; Alpine has no sudo here, so two stand-ins.
        sudo = ("mkdir -p /usr/local/sbin; printf '#!/bin/sh\\nshift 3\\nexec \"$@\"\\n' > /usr/local/sbin/sudo; "
                "printf '#!/bin/sh\\n' > /usr/local/sbin/visudo; chmod 755 /usr/local/sbin/*; ")
        for image, first in ((SERVER, ""), ("alpine", sudo)):
            with self.subTest(image):
                before = (f"{first}cat > /i; sh /i >/dev/null || exit; {stub}; {build}; {run} || exit; "
                          "cat /tmp/cmd /tmp/log; sh /s/uninstall.sh >&2; ls -d /var/lib/mirilla* /usr/local/sbin/mirilla*; "
                          "id mirilla-admin 2>/dev/null; true")
                done = self.box(before, install_script(), image)
                self.assertEqual(done.returncode, 0, done.stderr)
                command, *lines = done.stdout.rstrip("\n").split("\n")
                self.assert_folded(lines, command)
                self.assertIn("mirilla: removed; checked that nothing is left", done.stderr)

    def test_refuses_what_a_window_cannot_show(self):
        for command, text in (("touch /tmp/mark\t", "cannot be shown"), ("touch /tmp/mark \u202e", "cannot be shown"),
                              ("touch /tmp/mark \x1b[8m", "cannot be shown"),
                              *((f"touch /tmp/mark {char}", "cannot be shown") for char in
                                "\u3164\u2800\u034f\ufe0f\u05d0\u20dd\u00ad\u00a0"), ("true\n\n\n\ntouch /tmp/mark", "long blanks"),
                              ("true;" + " " * 20 + "touch /tmp/mark", "long blanks"), ("", "1 to 4000"),
                              ("touch /tmp/mark;" + "a" * 4000, "1 to 4000")):
            with self.subTest(command[:20]):
                self.untouched(agent("admin", "box", "--why", "x", command), text)
        self.untouched(agent("admin", "box", "--why", "x\nCommand: ls", "touch /tmp/mark"), "say why in one line")
        self.untouched(agent("admin", "box", "--why", "x" + " " * 60 + "Command: ls", "touch /tmp/mark"), "say why in one line")
        self.untouched(agent("admin", "../ca", "--why", "x", "touch /tmp/mark"), "name of the server")
        self.assertEqual(self.seen("window"), "")
        long = "echo " + "b" * 100 + "; echo end"
        self.assertTrue(self.ask(long).stdout.endswith("end\n"))
        self.assertIn("cancel if you did not read it whole", self.seen("asked"))
        self.assertIn(long, self.seen("window"))

    def log(self, *words):
        time.sleep(1)
        return root(PC, " ".join(["/opt/mirilla/mirilla", "log", *words])).stdout

    def test_the_notification_keeps_backslashes_and_says_when_it_cannot_be_shown(self):  # S16
        self.assertEqual(self.ask("true", answer="window").returncode, 0)
        self.assertEqual(agent("admin", "box", "--why", "x", "echo 'a\\tb'").returncode, 0)
        # notify-send reads escapes in a text: doubled, the notification shows exactly what runs.
        self.assertIn("Running as root on box echo 'a\\\\tb'\n", self.seen("notified"))
        self.assertNotIn("could not be shown", self.log().split("a\\\\tb")[-1])
        root(PC, "cp -p /usr/bin/notify-send /root/notify-send; printf '#!/bin/sh\\nexit 1\\n' > /usr/bin/notify-send")
        try:
            done = agent("admin", "box", "--why", "x", "echo unseen")
        finally:
            root(PC, "cp -p /root/notify-send /usr/bin/notify-send")
        self.assertEqual((done.returncode, done.stdout), (0, "unseen\n"), done.stderr)
        self.assertIn("the notification of this command on box could not be shown", self.log().split("echo unseen")[-1])

    def test_every_refused_request_is_in_the_log(self):  # S16
        for name, why, command in (("other", "x", "echo not-registered"), ("box", "x\ny", "echo bad-why"),
                                   ("box", "x", "echo bad\tcharacter"), ("../ca", "x", "echo bad-name"),
                                   ("box", "x", "echo " + "z" * 5000)):
            self.assertEqual(agent("admin", name, "--why", why, command).returncode, 1)
        log = self.log()
        for line in ('refused on other: "echo not-registered": no administrator access to other',
                     'refused on box: "echo bad-why": say why in one line',
                     'refused on box: "echo bad\\tcharacter": the command has characters',
                     'refused on "../ca": "echo bad-name": the name of the server is not valid',
                     'refused on box: "echo ' + "z" * 295 + '": the command takes'):
            self.assertIn(line, log)

    def test_the_log_keeps_the_commands_apart_from_the_questions(self):  # S16
        self.assertEqual(self.ask("echo kept-approval").returncode, 0)
        # Many more lines of the certificate authority than the log shows.
        dev("python3", "-c", "import socket\nfor n in range(120):\n s = socket.socket(socket.AF_UNIX)\n"
                             " s.connect('/run/mirilla-ca.sock'); s.sendall(b'x y z\\n'); s.recv(9); s.close()")
        log = self.log()
        self.assertTrue(log.startswith("## certificates\n"), log[:200])
        certificates, commands = log.split("## commands as root\n")
        self.assertIn("refused: key type", certificates)
        self.assertNotIn("kept-approval", certificates)
        self.assertGreaterEqual(len(certificates.splitlines()), 101)
        self.assertIn('"echo kept-approval"', commands)
        only = self.log("--admin")
        self.assertTrue(only.startswith("## refused commands\n"), only[:200])
        self.assertIn('"echo kept-approval"', only)
        self.assertNotIn("refused: key type", only)
        self.assertNotIn("## certificates", only)
        # Nor do many refusals push it out. The last lines go last, as in the rest of the log.
        self.hold(110, "/run/mirilla-admin.sock", "s.recv(9); s.sendall(b'no\\n'); s.recv(99); s.close()")
        refused, commands = self.log("--admin").split("## commands as root\n")
        self.assertGreaterEqual(refused.count("refused on null"), 90)
        self.assertRegex(commands, r'(?s)approved on box, once: "echo kept-approval".*finished on box with 0')
        self.assertNotIn("refused on", commands)

    @staticmethod
    def hold(many, path, then, wait=0):
        """So many callers of a service, one after another, each doing this."""
        dev("python3", "-c", "import socket, time\nheld = []\n"
                             f"for n in range({many}):\n s = socket.socket(socket.AF_UNIX); held.append(s)\n"
                             f" s.connect({path!r}); {then}\ntime.sleep({wait})")

    def test_idle_callers_do_not_keep_the_user_from_stopping(self):  # S16
        self.addCleanup(root, SERVER, "pkill -x sleep", check=False)
        self.assertEqual(self.ask("true", answer="window").returncode, 0)
        started = self.start("sleep 30")
        self.until(self.sleeping(1))
        idle = threading.Thread(target=self.hold, args=(70, "/run/mirilla-admin-stop.sock", "pass", 15))
        idle.start()
        self.addCleanup(idle.join)
        time.sleep(1)
        done = agent("admin-stop", "--running")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("cut the connection of 1 command, on box", done.stdout)
        started.communicate(timeout=10)

    def test_a_caller_that_leaves_or_sends_nonsense_is_in_the_log(self):  # S16
        self.assertEqual(self.ask("true", answer="window").returncode, 0)
        asked = '{"server": "box", "why": "x", "command": "touch /tmp/mark; echo left-at-once"}\n'
        self.hold(1, "/run/mirilla-admin.sock", f"s.sendall({asked.encode()!r}); s.close()")
        self.hold(1, "/run/mirilla-admin.sock", "s.sendall(b'[' * 60000 + b'\\n'); s.recv(9); s.recv(99)")
        log = self.log("--admin")
        self.assertIn('refused on box: "touch /tmp/mark; echo left-at-once": the caller left before the approval', log)
        self.assertIn("refused on null: null: incomplete request", log)
        self.assertNotIn("RecursionError", log)
        self.assertNotEqual(root(SERVER, "test -e /tmp/mark", check=False).returncode, 0)

    def test_a_slow_notification_does_not_count_as_a_running_command(self):  # S16
        self.assertEqual(self.ask("true", answer="window").returncode, 0)
        root(PC, "cp -p /usr/bin/notify-send /root/notify-send; printf '#!/bin/sh\\nsleep 9\\n' > /usr/bin/notify-send")
        self.addCleanup(root, PC, "cp -p /root/notify-send /usr/bin/notify-send")
        started = self.start("echo done")
        self.assertEqual(started.stdout.readline(), "done\n")
        time.sleep(1)
        self.assertIsNone(started.poll())  # it still waits for its notification
        self.assertEqual(agent("admin-stop", "--running").stdout, "every approval ended; the next command asks again\n")

    def test_admin_stop_says_what_still_runs(self):  # S16
        ended = "every approval ended; the next command asks again\n"
        self.assertEqual(agent("admin-stop").stdout, ended)
        self.assertEqual(self.ask("true", answer="window").returncode, 0)
        running = [self.start("echo begun; sleep 8") for _ in range(2)]
        self.until(self.sleeping(2))
        done = agent("admin-stop")
        self.assertEqual((done.returncode, done.stdout), (0, ended + "2 commands are still running, on box; to cut "
                                                             "their connection: mirilla admin-stop --running\n"))
        for started in running:  # untouched: they end by themselves
            self.assertEqual(started.communicate(), ("begun\n", ""))
        self.assertEqual(agent("admin-stop").stdout, ended)
        # A service that was killed leaves no command counted.
        self.assertEqual(self.ask("true", answer="window").returncode, 0)
        started = self.start("sleep 8")
        self.until(self.sleeping(1))
        root(PC, "systemctl kill -s KILL 'mirilla-admin@*'")
        started.communicate()
        self.assertEqual(agent("admin-stop").stdout, ended)
        self.assertNotIn(".running", root(PC, "ls -a /run/mirilla-admin").stdout)
        root(SERVER, "pkill -x sleep", check=False)

    def test_admin_stop_with_a_service_that_does_not_count(self):  # S16
        # As the one a plain setup keeps when the window programs are gone: it ends the approvals and says no more.
        older = ("import runpy, sys\ntool = runpy.run_path('/opt/mirilla/mirilla')\n"
                 "tool['main'].__globals__['administer'] = lambda *args, **asked: 0\n"
                 "try:\n sys.exit(tool['main'](sys.argv[1:]))\nexcept tool['Failed'] as exc:\n sys.exit(f'mirilla: {exc}')")
        done = dev("python3", "-c", older, "admin-stop")
        self.assertEqual((done.returncode, done.stdout, done.stderr),
                         (0, "every approval ended; the next command asks again\n", ""))
        done = dev("python3", "-c", older, "admin-stop", "--running")
        self.assertEqual((done.returncode, done.stderr), (1, "mirilla: no connection was cut: run mirilla setup --admin "
                                                            "to update the service\n"))

    def test_admin_stop_never_says_it_cut_what_it_did_not(self):  # S16
        # The service gave up reading before the request came: it counts the commands, and cuts none.
        late = ("import runpy, sys\ntool = runpy.run_path('/opt/mirilla/mirilla')\n"
                "def administer(path, got, **asked):\n got.update(running=['box'], cut=False)\n"
                "tool['main'].__globals__['administer'] = administer\n"
                "try:\n sys.exit(tool['main'](sys.argv[1:]))\nexcept tool['Failed'] as exc:\n sys.exit(f'mirilla: {exc}')")
        done = dev("python3", "-c", late, "admin-stop", "--running")
        self.assertEqual((done.returncode, done.stderr), (1, "mirilla: the service did not take the request to cut what "
                                                            "runs now; run it again\n"))
        self.assertNotIn("cut", done.stdout)
        slow = root(PC, "python3 -c \"import socket, time\ns = socket.socket(socket.AF_UNIX)\n"
                        "s.connect('/run/mirilla-admin-stop.sock'); time.sleep(3); print(s.recv(999))\"").stdout
        self.assertIn('"cut": false', slow)

    def test_the_log_says_when_it_may_not_show_all(self):  # S16
        self.shim(PC, "journalctl", "echo '-- No entries --'; echo 'Hint: you may not see all' >&2; exit 1")
        done = agent("log", "--admin")
        self.assertIn("Hint: you may not see all", done.stderr)

    def test_admin_stop_running_cuts_the_connection(self):  # S16
        ended = "every approval ended; the next command asks again\n"
        self.addCleanup(root, SERVER, "pkill -x sleep", check=False)
        self.assertEqual(self.ask("true", answer="window").returncode, 0)
        started = self.start("echo begun; sleep 30")
        self.until(self.sleeping(1))
        done = agent("admin-stop", "--running")
        self.assertEqual((done.returncode, done.stdout), (0, ended + "cut the connection of 1 command, on box; it may "
                                                             "go on at the server: look there before you repeat it\n"))
        out, errors = started.communicate(timeout=10)
        self.assertEqual((started.returncode, out), (1, "begun\n"), errors)
        self.assertIn("mirilla: cut with mirilla admin-stop --running; the command may still be running", errors)
        self.assertTrue(self.sleeping(1)())  # what was said: the server goes on
        self.assertEqual(agent("admin-stop").stdout, ended)
        self.assertIn("cut on box, it may still be running there: cut with mirilla admin-stop --running", self.log())
        # Also when the caller no longer reads what the command says.
        self.assertEqual(self.ask("true", answer="window").returncode, 0)
        started = self.start("yes")
        self.until(lambda: root(SERVER, "pgrep -x yes", check=False).returncode == 0)
        root(PC, "pkill -STOP -f 'mirilla admin box'")
        self.addCleanup(root, PC, "pkill -CONT -f 'mirilla admin box'", check=False)
        time.sleep(2)
        self.assertIn("cut the connection of 1 command", agent("admin-stop", "--running").stdout)
        self.until(lambda: ".running" not in root(PC, "ls -a /run/mirilla-admin").stdout)
        self.until(lambda: root(SERVER, "pgrep -x yes", check=False).returncode == 1)
        root(PC, "pkill -CONT -f 'mirilla admin box'")
        started.communicate(timeout=20)
        self.assertEqual(started.returncode, 1)

    def test_a_caller_that_leaves_while_its_command_runs_is_logged_as_that(self):  # S16
        self.addCleanup(root, SERVER, "pkill -x sleep", check=False)
        self.assertEqual(self.ask("true", answer="window").returncode, 0)
        self.start("sleep 8 # left-behind")
        self.until(self.sleeping(1))
        root(PC, "pkill -f 'mirilla admin box'")
        time.sleep(1)
        after = self.log().split("left-behind")[-1]
        self.assertIn("cut on box, it may still be running there: the caller left while its command ran", after)
        self.assertNotIn("before the approval", after)

    def test_a_plain_add_says_when_root_s_list_keeps_the_old_address(self):  # S16
        self.addCleanup(self.readd)
        root(PC, f"sed -i '1s/server/old/' {LISTED}")
        self.shim(PC, "sudo", "exit 1")
        done = agent("add", "box", "admin@server", "-i", "/home/dev/admin")
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("The server did change, and root's list here still has the old address: run the same add again, "
                      "or mirilla remove", done.stderr)

    def test_plain_setup_without_the_window_programs_keeps_the_administrator_part(self):  # S16
        root(PC, "rm -rf /root/newer; cp -r /opt/mirilla /root/newer; for f in local/admin-run local/saved.py "
                 "server/files.sh server/mirilla-gate; do echo '# newer' >> /root/newer/$f; done")
        newer = "SUDO_USER=dev MIRILLA_SEAL=host sh /root/newer/local/setup.sh"

        def administrator():
            return root(PC, f"sha256sum {LIB}/local/admin-run {LIB}/local/saved.py {LIB}/server/files.sh "
                            f"{LIB}/local/register.sh /etc/mirilla/admin.pub "
                            f"/etc/mirilla/admin.cred {POLICY} /etc/systemd/system/mirilla-admin*.s*; "
                            "systemctl is-active mirilla-admin.socket mirilla-admin-stop.socket").stdout

        self.addCleanup(root, PC, base.SETUP)
        before = administrator()
        for tool in ("zenity", "notify-send", "pkcheck"):
            with self.subTest(tool):
                root(PC, f"mv /usr/bin/{tool} /root/{tool}.away")
                try:
                    done = root(PC, newer, check=False)
                finally:
                    root(PC, f"mv /root/{tool}.away /usr/bin/{tool}")
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIn(f"mirilla: warning: administrator access needs {tool} to ask you; it stays as it was",
                              done.stderr)
                self.assertEqual(root(PC, f"tail -n 1 {LIB}/server/mirilla-gate").stdout, "# newer\n")
                self.assertEqual(administrator(), before)
        self.assertEqual(self.ask("echo still").stdout, "still\n")
        # With them there again, the administrator part is updated too.
        root(PC, newer)
        self.assertEqual(root(PC, f"tail -n 1 {LIB}/local/admin-run").stdout, "# newer\n")

    def test_one_request_at_a_time(self):
        root(PC, "echo slow > /tmp/answer")
        first = self.start("touch /tmp/mark")
        self.until(lambda: self.seen("window"))
        self.untouched(agent("admin", "box", "--why", "x", "touch /tmp/mark"), "another request is waiting")
        first.wait()

    def test_the_user_cannot_reach_the_key_or_the_approvals(self):
        for path in ("/etc/mirilla/admin.cred", "/run/mirilla-admin/box", "/run/credentials"):
            self.assertNotEqual(dev("sh", "-c", f"cat {path} || ls {path}/*admin*").returncode, 0)
        for path in (LISTED, "/run/mirilla-admin", LIB + "/local/admin-run", LIB + "/local/register.sh", POLICY):
            self.assertEqual(dev("test", "-e", path).returncode, 0, path)
            self.assertNotEqual(dev("test", "-w", path).returncode, 0, path)
        self.assertNotIn("PRIVATE", root(PC, "cat /etc/mirilla/admin.cred").stdout)
        # The read-only certificates do not open the new account.
        for user in ("mirilla-admin", "root"):
            done = base.raw("-oIdentitiesOnly=yes", user, "id")
            self.assertEqual((done.returncode, done.stdout), (255, ""))
        # The server's address comes from root's list, not from the user's.
        path = "/home/dev/.config/mirilla/servers.json"
        good = dev("cat", path).stdout
        self.addCleanup(docker, "exec", "-i", "-u", "dev", PC, "sh", "-c", f"cat > {path}", input=good)
        dev("sh", "-c", f"sed -i 's/\"server\"/\"elsewhere\"/' {path}")
        self.assertEqual(self.ask("hostname").stdout, root(SERVER, "hostname").stdout)
        self.assertIn("on box (server, port 22)", self.seen("window"))

    def test_nothing_runs_unlogged_or_on_another_server(self):
        root(SERVER, "mv /usr/bin/logger /usr/bin/logger.away")
        try:
            done = self.ask("touch /tmp/mark")
        finally:
            root(SERVER, "mv /usr/bin/logger.away /usr/bin/logger")
        self.assertEqual((done.returncode, done.stdout), (2, ""))
        self.assertIn("not run, because it could not be logged", done.stderr)
        root(PC, f"cp -p {LISTED} /root/box; rm -f /root/k*; ssh-keygen -q -t ed25519 -N '' -f /root/k;"
                 f"{{ head -1 /root/box; echo box $(cut -d' ' -f1,2 /root/k.pub); }} > {LISTED}")
        self.addCleanup(root, PC, f"cp -p /root/box {LISTED}")
        done = self.ask("touch /tmp/mark")
        self.assertEqual((done.returncode, done.stdout), (255, ""), done.stderr)
        self.assertIn("may have run or not", done.stderr)
        self.assertNotEqual(root(SERVER, "test -e /tmp/mark", check=False).returncode, 0)

    def test_reading_still_works_and_add_can_be_repeated(self):
        self.ok("status")
        self.assertEqual(self.ok("check"), "ok\n")
        root(SERVER, f"echo 'restrict,command=\"/usr/local/sbin/mirilla-admin\" ssh-ed25519 AAAAother "
                     f"mirilla-admin@other' >> {KEYS}")
        self.readd()
        lines = root(SERVER, f"cat {KEYS}").stdout.splitlines()
        self.assertEqual([line.split()[-1].split("@")[0] for line in lines], ["mirilla-admin"] * 2)
        self.assertEqual(root(SERVER, "find /tmp -name 'tmp.*'").stdout, "")
        before = root(PC, "cat /etc/mirilla/admin.pub").stdout
        root(PC, f"rm {POLICY}")
        self.assertEqual(root(PC, base.SETUP).returncode, 0)  # a plain setup keeps and updates it
        self.assertEqual(root(PC, "cat /etc/mirilla/admin.pub").stdout, before)
        root(PC, f"test -e {POLICY}")
        self.assertEqual(self.ask("echo still").stdout, "still\n")

    def test_show_lists_the_administrator_changes_and_prints_the_script(self):  # S14
        self.shim(PC, "ssh", 'case "$*" in *base64*) printf %s "$*" > /tmp/sent; exit 1;; esac\n'
                             'case "$*" in *-G*) ;; *) echo "$*" >> /tmp/connected;; esac\nexec /usr/bin/ssh "$@"')
        root(PC, "rm -f /tmp/sent /tmp/connected")
        show = ("add", "fresh", "admin@nowhere.invalid", "--show")
        self.assertNotIn("mirilla-admin", agent(*show).stdout)
        done = agent(*show, "--admin")
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        text, script = done.stdout.split("The script that would run as root:\n\n")
        for part in ("basic mode, with administrator access", "account mirilla-admin", "/var/lib/mirilla-admin",
                     "/usr/local/sbin/mirilla-admin", "sudo rule /etc/sudoers.d/mirilla-admin", "ANY command as root",
                     "/etc/mirilla/admin/fresh", "opens no ports, leaves nothing running"):
            self.assertIn(part, text)
        self.assertIn(" ".join(dev("cat", "/etc/mirilla/admin.pub").stdout.split()[:2]), script)
        self.assertIn("MIRILLA_ADMIN_EOF", script)
        self.assertEqual(root(PC, "cat /tmp/connected /tmp/sent", check=False).stdout, "")
        # It is the very script that add sends.
        self.assertEqual(self.add().returncode, 1)
        packed = re.search(r"echo (\S+) \| base64 -d", root(PC, "cat /tmp/sent").stdout).group(1)
        self.assertEqual(base64.b64decode(packed).decode(), script)
        root(PC, "mv /etc/mirilla/admin.pub /root/admin.pub.away")
        self.addCleanup(root, PC, "mv /root/admin.pub.away /etc/mirilla/admin.pub")
        self.assertIn("(made by mirilla setup --admin)", agent(*show, "--admin").stdout)

    def test_add_admin_stops_before_changing_what_is_not_ours(self):  # S14
        state = ("state() { find /etc/passwd /etc/group /etc/shadow /etc/sudoers.d /var/lib/mirilla* /usr/local/sbin "
                 "-exec stat -c '%n %U %G %a %y' {} + 2>/dev/null; }; ")
        cases = (("useradd -m mirilla-admin", "another mirilla-admin account already exists; nothing was changed"),
                 ("groupadd mirilla-admin", "a group named mirilla-admin already exists; nothing was changed"),
                 (f"echo 'ana ALL=(ALL) ALL' > {RULE}", f"{RULE} holds another rule; nothing was changed"),
                 ("mkdir /var/lib/mirilla-admin; echo x > /var/lib/mirilla-admin/data",
                  "/var/lib/mirilla-admin already holds something else; nothing was changed"),
                 ("mv /usr/sbin/visudo /root/visudo", "the server needs sudo installed"),
                 ("useradd -m mirilla", "another mirilla account already exists; nothing was changed"),
                 # A program of that name that is not mirilla's.
                 ("echo '#!/bin/sh' > /usr/local/sbin/mirilla-admin",
                  "/usr/local/sbin/mirilla-admin is not mirilla's; nothing was changed"),
                 ("ln -s /bin/true /usr/local/sbin/mirilla-admin",
                  "/usr/local/sbin/mirilla-admin is not mirilla's; nothing was changed"),
                 ("echo '#!/bin/sh' > /usr/local/sbin/mirilla-gate",
                  "/usr/local/sbin/mirilla-gate is not mirilla's; nothing was changed"))
        script = install_script()
        for before, said in cases:
            with self.subTest(said):
                done = self.box(f"{state}{before}; cat > /i; state > /before; sh /i; echo exit=$?; state > /after; "
                                "diff /before /after && echo unchanged", script)
                self.assertEqual(done.stdout, "exit=3\nunchanged\n", done.stderr)
                self.assertEqual(done.stderr, f"mirilla: {said}\n")

    def test_remove_leaves_an_administrator_that_is_not_ours(self):  # S14
        with open(base.os.path.join(base.TOOL, "server", "uninstall.sh"), encoding="utf-8") as fh:
            script = fh.read()
        person = (f"useradd -m mirilla-admin; echo 'mirilla-admin ALL=(ALL) ALL' > {RULE}; cat > /u; sh /u; cat {RULE}; "
                  "id -u mirilla-admin >/dev/null")
        group = "useradd ana; groupadd mirilla-admin; usermod -aG mirilla-admin ana; cat > /u; sh /u; id -nG ana"
        folder = ("mkdir /var/lib/mirilla-admin; echo one > /var/lib/mirilla-admin/data; cat > /u; sh /u; "
                  "cat /var/lib/mirilla-admin/data")
        for before, kept, named in ((person, "mirilla-admin ALL=(ALL) ALL\n", RULE),
                                    (group, "ana mirilla-admin\n", "the group mirilla-admin"),
                                    (folder, "one\n", "/var/lib/mirilla-admin")):
            with self.subTest(named):
                done = self.box(before, script)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertTrue(done.stdout.endswith(kept), done.stdout + done.stderr)
                self.assertIn(f"mirilla: left alone, not mirilla's to remove: {named}\n", done.stderr)
                self.assertIn("mirilla: removed; checked that nothing of mirilla is left\n", done.stdout)

    def test_remove_leaves_a_program_that_is_not_ours(self):  # S16
        with open(base.os.path.join(base.TOOL, "server", "uninstall.sh"), encoding="utf-8") as fh:
            script = fh.read()
        done = self.box("cat > /u; for p in mirilla-admin mirilla-gate; do echo their-$p > /usr/local/sbin/$p; done; "
                        "sh /u; echo exit=$?; cat /usr/local/sbin/mirilla-admin /usr/local/sbin/mirilla-gate", script)
        self.assertTrue(done.stdout.endswith("exit=0\ntheir-mirilla-admin\ntheir-mirilla-gate\n"),
                        done.stdout + done.stderr)
        for program in ("mirilla-admin", "mirilla-gate"):
            self.assertIn(f"mirilla: left alone, not mirilla's to remove: /usr/local/sbin/{program}\n", done.stderr)
        self.assertIn("mirilla: removed; checked that nothing of mirilla is left\n", done.stdout)

    def test_programs_of_released_versions_count_as_ours(self):  # S16
        # The lines by which they are known, as they were released: an update must keep working.
        marks = {"mirilla-gate": "# mirilla-gate: the only program the mirilla account can run, whatever the client "
                                 "asks for.",
                 "mirilla-admin": "# Runs the command the user approved on his computer, and leaves it in this "
                                  "server's log first. logger cuts what"}
        old = "".join(f"cat > /usr/local/sbin/{name} <<'END'\n#!/bin/sh\n{line}\nEND\n" for name, line in marks.items())
        done = self.box(f"{old}cat > /i; sh /i >/dev/null; echo install=$?; sh /s/uninstall.sh; "
                        "ls /usr/local/sbin", install_script())
        self.assertEqual(done.stdout.splitlines()[0], "install=0", done.stderr)
        self.assertIn("mirilla: removed; checked that nothing is left\n", done.stdout)
        self.assertNotIn("mirilla-", done.stdout.split("record of the questions\n")[1])

    def test_says_when_the_ssh_settings_would_refuse_the_account(self):  # S14
        conf = "/etc/ssh/sshd_config.d/zz-test.conf"
        script = install_script()
        for setting, warned in (("", None), ("AllowUsers admin mirilla", "AllowUsers"),
                                ("AllowUsers admin mirilla-admin@10.*", None), ("AllowUsers mirilla*", None),
                                ("AllowGroups sudo mirilla", "AllowGroups"), ("AllowGroups mirilla-admin", None),
                                ("Match User mirilla-admin\\n AllowUsers ana", "AllowUsers")):
            with self.subTest(setting):
                done = self.box(f"mkdir -p /run/sshd; printf '%b\\n' '{setting}' > {conf}; "
                                f"cksum {conf} /etc/ssh/sshd_config > /before; cat > /i; sh /i >/dev/null; echo exit=$?; "
                                f"cksum {conf} /etc/ssh/sshd_config | diff /before - && echo unchanged", script)
                self.assertEqual(done.stdout, "exit=0\nunchanged\n", done.stderr)
                if warned:
                    self.assertIn(f"mirilla: WARNING: the SSH settings of this server have {warned} without "
                                  "mirilla-admin", done.stderr)
                else:
                    self.assertNotIn("WARNING", done.stderr)

    def test_setup_keeps_what_works_when_it_fails_or_the_key_is_lost(self):  # S14
        def installed():
            return root(PC, f"sha256sum $(find {LIB} -type f | sort) /etc/mirilla/ca.pub").stdout

        before = installed()
        root(PC, "mv /usr/bin/zenity /root/zenity")
        try:
            done = root(PC, SETUP, check=False)  # asked for by name, it needs the windows
        finally:
            root(PC, "mv /root/zenity /usr/bin/zenity")
        self.assertEqual(done.returncode, 3, done.stderr)
        self.assertIn("mirilla: administrator access needs zenity to ask you", done.stderr)
        self.assertEqual(installed(), before)
        # A step that fails while the key is being made leaves no half of it.
        root(PC, "cp -p /etc/mirilla/admin.cred /root/admin.cred; echo broken > /etc/mirilla/admin.cred; "
                 "mount --bind /etc/hostname /etc/mirilla/admin.pub")
        try:
            done = root(PC, base.SETUP, check=False)
        finally:
            root(PC, "umount /etc/mirilla/admin.pub; cp -p /root/admin.cred /etc/mirilla/admin.cred")
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertEqual(root(PC, "ls /etc/mirilla/*.new /dev/shm/mirilla*; true", check=False).stdout, "")
        self.assertEqual(installed(), before)
        self.assertEqual(self.ask("echo still").stdout, "still\n")
        # A key this computer cannot open any more is replaced, and said.
        self.addCleanup(self.readd)
        public = root(PC, "cat /etc/mirilla/admin.pub").stdout
        root(PC, "echo broken > /etc/mirilla/admin.cred")
        done = root(PC, base.SETUP)
        self.assertIn("mirilla: this computer could not open its administrator key (kept as "
                      "/etc/mirilla/admin.cred.old), so it made a new one: run mirilla add again for every server "
                      "that has --admin", done.stderr)
        self.assertNotIn("its authority", done.stderr)
        self.assertNotEqual(root(PC, "cat /etc/mirilla/admin.pub").stdout, public)

    def test_setup_warns_that_the_docker_group_goes_around_the_approval(self):
        root(PC, "groupadd -f docker; gpasswd -a dev docker >/dev/null")
        self.addCleanup(root, PC, "gpasswd -d dev docker >/dev/null")
        self.assertIn("WARNING: that includes the administrator key", root(PC, base.SETUP).stderr)

    def test_zz_remove_takes_everything_out(self):
        # What a command left in the account's folder is said, never deleted.
        self.assertEqual(self.ask("echo kept > left-by-a-command").returncode, 0)
        done = remove()
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("mirilla: still there: /var/lib/mirilla-admin\n", done.stderr)
        self.assertIn("something is left on the server", done.stderr)
        self.assertNotIn("nothing is left", done.stdout + done.stderr)
        self.assertEqual(root(SERVER, "cat /var/lib/mirilla-admin/left-by-a-command").stdout, "kept\n")
        self.assertEqual(agent("list").stdout, "box\tserver:22\n")
        root(SERVER, "rm /var/lib/mirilla-admin/left-by-a-command")
        done = remove()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("mirilla: removed; checked that nothing is left", done.stdout)
        left = root(SERVER, "ls -d /var/lib/mirilla* /usr/local/sbin/mirilla* /etc/sudoers.d/mirilla*; "
                            "id mirilla-admin; getent group mirilla-admin", check=False)
        self.assertEqual(left.stdout, "")
        self.assertEqual(root(PC, "ls /etc/mirilla/admin").stdout, "")
        self.assertIn("no administrator access", agent("admin", "box", "--why", "x", "id").stderr)
        # Somebody else's account of the same name keeps its rule, and nothing of ours is added next to it.
        root(SERVER, f"useradd -m -d /home/ops mirilla-admin; echo 'mirilla-admin ALL=(ALL) /usr/bin/id' > {RULE}")
        self.addCleanup(root, SERVER, f"userdel -r mirilla-admin; rm {RULE}", check=False)
        self.assertIn("another mirilla-admin account already exists; nothing was changed", self.add().stderr)
        self.assertNotEqual(root(SERVER, "id mirilla", check=False).returncode, 0)
        done = remove()
        self.assertEqual(done.returncode, 0, done.stderr)
        for named in ("the account mirilla-admin", RULE):
            self.assertIn(f"mirilla: left alone, not mirilla's to remove: {named}\n", done.stderr)
        self.assertEqual(root(SERVER, f"id -un mirilla-admin; ls {RULE}").stdout, f"mirilla-admin\n{RULE}\n")

    def test_zzz_setup_remove_takes_the_administrator_parts_too(self):  # S14
        def left():
            return root(PC, f"ls -d /etc/mirilla/admin* /run/mirilla-admin* {POLICY} /etc/systemd/system/mirilla-admin* "
                            "/etc/systemd/system/*.wants/mirilla-admin*; systemctl list-units --all --no-legend "
                            "'mirilla-admin*'", check=False).stdout

        for part in ("admin.cred", "admin.pub", POLICY, "mirilla-admin.socket", "mirilla-admin-stop.socket"):
            self.assertIn(part, left())
        root(PC, f"mount --bind /etc/hostname {POLICY}")  # cannot be deleted
        done = root(PC, f"sh {LIB}/local/setup.sh remove", check=False)
        root(PC, f"umount {POLICY}")
        self.assertEqual(done.returncode, 4, done.stdout)
        self.assertIn(f"mirilla: still there: {POLICY}", done.stderr)
        self.assertNotIn("nothing is left", done.stdout + done.stderr)
        done = root(PC, "sh /opt/mirilla/local/setup.sh remove")
        self.assertIn("removed from this computer; checked that nothing is left", done.stdout)
        self.assertEqual(left(), "")
        root(PC, base.SETUP)  # a plain setup does not bring it back
        self.assertEqual(left(), "")
        self.assertIn("administrator access is not ready", agent("admin", "box", "--why", "x", "id").stderr)
        root(PC, "cat > /etc/sudoers.d/dev-test; chmod 440 /etc/sudoers.d/dev-test",
             input="Defaults env_keep += MIRILLA_SEAL\n")
        self.addCleanup(root, PC, "rm /etc/sudoers.d/dev-test")
        done = dev("env", "MIRILLA_SEAL=host", "/opt/mirilla/mirilla", "setup", "--admin")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("mirilla-admin.socket", left())
        done = root(PC, "sh /opt/mirilla/local/setup.sh remove")
        self.assertIn("mirilla: the administrator key is destroyed too", done.stdout)
        self.assertEqual(dev("/opt/mirilla/mirilla", "setup", "--admin", "--remove").returncode, 2)


if __name__ == "__main__":
    unittest.main()
