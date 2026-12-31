"""Saved actions, and files changed with a copy kept. Uses the containers of test_admin."""

import base64
import hashlib
import subprocess
import time
import unittest

import test_admin as admin
import test_mirilla as base
from test_mirilla import LIB, PC, SERVER, TOOL, agent, dev, docker, root

# As test_admin's user, who types a password each time one is asked; more than were given are wrong.
USER = r"""
import os, pty, select, subprocess, sys, time
passwords, words = sys.argv[1].split(","), sys.argv[2:]
caller = subprocess.Popen(["sh", "-c", 'read go; exec /opt/mirilla/mirilla "$@"', "sh", *words], stdin=subprocess.PIPE)
pid, screen = pty.fork()
if pid == 0:
    os.execvp("pkttyagent", ["pkttyagent", "--process", str(caller.pid)])
time.sleep(1)
caller.stdin.write(b"go\n"); caller.stdin.close()
seen, typed = b"", 0
while caller.poll() is None:
    if select.select([screen], [], [], 0.1)[0]:
        try:
            seen += os.read(screen, 9999)
        except OSError:
            break
        if seen.count(b"assword:") > typed:
            os.write(screen, (passwords[typed] if typed < len(passwords) else "none").encode() + b"\n")
            typed += 1
code = caller.wait()
os.kill(pid, 15)
open("/tmp/asked", "wb").write(seen)
sys.exit(code)
"""
ACTIONS = "/etc/mirilla/actions"
COPIES = "/var/backups/mirilla"
# The one answer for whatever happens once the file was read: it tells nothing of it.
UNSEEN = ("mirilla: nothing was written: the user did not approve it, or the change could not be shown. A file can be "
          "changed this way if it is text of up to 200 KB without symbols, with up to 400 changed lines and no 20 "
          "spaces in a row near them, in folders that only root can change; mirilla log says why. Do not ask again unless the user says so\n")


class Saved(unittest.TestCase):
    ok, readd, shim, box = base.Mirilla.ok, base.Mirilla.readd, base.Mirilla.shim, base.Mirilla.box
    add = staticmethod(admin.Admin.add)

    @classmethod
    def setUpClass(cls):
        admin.Admin.setUpClass.__func__(cls)

    def setUp(self):
        self.assertEqual(self.added.returncode, 0, self.added.stderr)
        root(PC, f"rm -f /tmp/window /tmp/asked /tmp/answer; rm -rf {ACTIONS}/*; faillock --reset")
        root(SERVER, f"rm -rf {COPIES} /srv/t /srv/other /tmp/mark; mkdir -p /srv/t")
        self.assertEqual(agent("admin-stop").returncode, 0)

    # The user and his screen.
    def m(self, *words, passwords="right,right", answer="once"):
        root(PC, f"faillock --reset; echo {answer} > /tmp/answer; chmod 644 /tmp/answer; rm -f /tmp/window /tmp/asked")
        return dev("python3", "-c", USER, passwords, *words)

    def start(self, *words, answer="slow"):
        root(PC, f"echo {answer} > /tmp/answer; chmod 644 /tmp/answer; rm -f /tmp/window /tmp/asked")
        started = subprocess.Popen(["docker", "exec", "-u", "dev", "-e", "HOME=/home/dev", PC, "python3", "-c", USER,
                                    "right,right", *words], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(started.communicate)
        return started

    def until_shown(self, text):
        for _ in range(200):
            if text in self.seen("window"):
                return
            time.sleep(0.1)
        self.fail(f"the window did not show {text}: {self.seen('window')}\n{self.log()[-2000:]}")

    def seen(self, name):
        return root(PC, f"cat /tmp/{name} 2>/dev/null || true").stdout

    def local(self, content):
        docker("exec", "-i", "-u", "dev", PC, "sh", "-c", "cat > /home/dev/new", input=content)

    def put(self, path, content, why="test", **how):
        self.local(content)
        return self.m("put", "box", path, "/home/dev/new", "--why", why, **how)

    def undo(self, number, *more, **how):
        return self.m("undo", "box", number, "--why", "back", *more, **how)

    def server(self, path, content, mode="644", owner="root"):
        root(SERVER, f"mkdir -p $(dirname {path}); cat > {path}; chown {owner} {path}; chmod {mode} {path}",
             input=content)

    def read(self, path):
        return root(SERVER, f"cat {path}").stdout

    def stat(self, path):
        return root(SERVER, f"stat -c '%a %U:%G' {path}").stdout.strip()

    def number(self, done):
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        return done.stdout.split("copy ")[1].split(")")[0]

    def state(self):
        """Everything a refused request must leave as it was: the files, the copies and the actions."""
        files = (f"find /srv {COPIES} -mindepth 1 ! -name .lock ! -path {COPIES} 2>/dev/null | sort | while read -r f; "
                 "do stat -c '%n %U:%G %a %F %N' \"$f\"; [ -L \"$f\" ] || [ ! -f \"$f\" ] || sha256sum \"$f\"; done")
        return (root(SERVER, files).stdout,
                root(PC, f"find {ACTIONS} -type f -exec sha256sum {{}} + | sort", check=False).stdout)

    def log(self):
        time.sleep(1)
        return root(PC, "/opt/mirilla/mirilla log --admin").stdout

    def refused(self, done, text, before):
        self.assertEqual((done.returncode, done.stdout), (1, ""), done.stderr)
        self.assertIn(text, done.stderr)
        self.assertEqual(self.state(), before)
        self.assertNotEqual(root(SERVER, "test -e /tmp/mark", check=False).returncode, 0)

    def save(self, name, command, why="for the test", **how):
        return self.m("action", "add", "box", name, "--why", why, command, **how)

    def do(self, name="touch", **how):
        return self.m("do", "box", name, "--why", "now", **how)

    # Saved actions.
    def test_an_action_is_saved_listed_run_and_removed(self):  # S18
        self.assertEqual(agent("actions").stdout, "no saved actions\n")
        command = "id -un\necho done"
        done = self.save("who", command, why="see who runs it")
        self.assertEqual((done.returncode, done.stdout, done.stderr), (0, "saved: who on box\n", ""))
        window = self.seen("window")
        self.assertIn("An agent asks to SAVE an action for box (server, port 22). Nothing runs now.", window)
        self.assertIn("Action: who\nWhat it is for, in its own words: see who runs it\n", window)
        self.assertTrue(window.endswith(f"Command: 2 lines, {len(command)} characters. Read it to the end.\n\n"
                                        f"{command}\n"), window)
        self.assertIn("mirilla: save the action who for box: id -un ⏎ echo done", self.seen("asked"))
        listed = "box who\n  for: see who runs it\n  command: id -un\n           echo done\n"
        self.assertEqual(agent("actions").stdout, listed)
        self.assertEqual(agent("actions", "box").stdout, listed)
        self.assertEqual(agent("actions", "other").stdout, "no saved actions\n")
        self.assertEqual(root(PC, f"stat -c '%a %U' {ACTIONS}/box/who {ACTIONS}/box {ACTIONS}").stdout,
                         "644 root\n755 root\n755 root\n")
        done = self.do("who")
        self.assertEqual((done.returncode, done.stdout, done.stderr), (0, "root\ndone\n", ""))
        window = self.seen("window")
        self.assertIn("An agent asks to run the saved action who AS ROOT on box (server, port 22).\n\n"
                      "Saved for: see who runs it\nWhy now, in its own words: now\n", window)
        self.assertTrue(window.endswith(f"\n{command}\n"), window)
        self.assertIn("mirilla: the saved action who on box: id -un ⏎ echo done", self.seen("asked"))
        self.assertIn('saved action who on box', self.log())
        self.assertIn('approved on box, once: "id -un\\necho done"', self.log())
        # Replacing it shows both.
        self.assertEqual(self.save("who", "id -u").returncode, 0)
        window = self.seen("window")
        self.assertIn(f"It replaces this command:\n\n{command}\n\n", window)
        self.assertTrue(window.endswith("\nid -u\n"), window)
        self.assertEqual(self.do("who").stdout, "0\n")
        done = self.m("action", "remove", "box", "who", "--why", "not used")
        self.assertEqual((done.returncode, done.stdout, done.stderr), (0, "removed: who on box\n", ""))
        self.assertIn("An agent asks to REMOVE a saved action of box", self.seen("window"))
        self.assertIn("\nid -u\n", self.seen("window"))
        self.assertIn("mirilla: remove the saved action who of box: id -u", self.seen("asked"))
        self.assertEqual(agent("actions").stdout, "no saved actions\n")
        self.refused(self.do("who"), "there is no saved action who for box", self.state())

    def test_actions_ask_every_time_and_never_use_or_give_the_minutes(self):  # S18
        self.assertEqual(self.save("touch", "touch /tmp/mark").returncode, 0)
        # An approval of 10 minutes is for "admin" only.
        self.assertEqual(self.m("admin", "box", "--why", "x", "true", answer="window").returncode, 0)
        before = self.state()
        for how in ({"answer": "deny"}, {"answer": "window"}, {"passwords": "wrong"}):
            with self.subTest(how):
                self.refused(self.do(**how), "did not approve", before)
                self.refused(self.save("touch", "true", **how), "did not approve", before)
                self.refused(self.save("more", "true", **how), "did not approve", before)
                self.refused(self.m("action", "remove", "box", "touch", "--why", "x", **how), "did not approve",
                             before)
        # An agent that answers the window by itself has no password to type.
        self.refused(agent("do", "box", "touch", "--why", "x"), "can ask for the password", before)
        self.assertEqual(agent("admin-stop").returncode, 0)
        self.assertEqual(self.do().returncode, 0)  # given by the password, once
        root(SERVER, "rm /tmp/mark")
        self.assertEqual(root(PC, "ls /run/mirilla-admin").stdout, "")
        self.refused(self.do(answer="deny"), "did not approve", before)

    def test_an_action_changed_while_the_user_is_asked_does_nothing(self):  # S18
        self.assertEqual(self.save("touch", "touch /tmp/mark").returncode, 0)
        swap = f"sed -i 's/touch .tmp.mark/reboot/' {ACTIONS}/box/touch"
        for words, shown in ((("do", "box", "touch", "--why", "x"), "run the saved action"),
                             (("action", "add", "box", "touch", "--why", "x", "true"), "SAVE an action"),
                             (("action", "remove", "box", "touch", "--why", "x"), "REMOVE a saved action")):
            with self.subTest(shown):
                root(PC, f"""printf '{{"command": "touch /tmp/mark", "why": "w"}}' > {ACTIONS}/box/touch""")
                started = self.start(*words)
                self.until_shown(shown)
                root(PC, swap)
                out, errors = started.communicate()
                self.assertEqual((started.returncode, out), (1, ""), errors)
                self.assertIn("the saved action changed while the user was asked, so nothing was done", errors)
                self.assertIn('"reboot"', root(PC, f"cat {ACTIONS}/box/touch").stdout)
                self.assertNotEqual(root(SERVER, "test -e /tmp/mark", check=False).returncode, 0)

    def test_a_damaged_action_can_be_removed_or_replaced(self):  # S18
        for text in ("{", "[]", '{"command": 1}'):
            for words in (("action", "remove", "box", "bad", "--why", "x"), ("action", "add", "box", "bad", "--why", "x", "id")):
                with self.subTest(text, words=words[1]):
                    root(PC, f"mkdir -p {ACTIONS}/box; cat > {ACTIONS}/box/bad", input=text)
                    self.assertIn("is damaged; remove it and add it again", self.do("bad").stderr)
                    done = self.m(*words)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertIn("(damaged, it cannot be shown)", self.seen("window"))
        self.assertIn("uid=0", self.do("bad").stdout)

    def test_refused_action_requests(self):  # S18
        self.assertEqual(self.save("touch", "touch /tmp/mark").returncode, 0)
        before = self.state()
        for words, said in (
                (("action", "add", "box", "../x", "--why", "x", "id"), "name of the action"),
                (("action", "add", "box", "A", "--why", "x", "id"), "name of the action"),
                (("action", "add", "../box", "a", "--why", "x", "id"), "name of the server"),
                (("action", "add", "other", "a", "--why", "x", "id"), "no administrator access to other"),
                (("action", "add", "box", "a", "--why", "x\ny", "id"), "say why in one line"),
                (("action", "add", "box", "a", "--why", "x", "id\t"), "cannot be shown"),
                (("action", "add", "box", "a", "--why", "x", "a" * 4001), "1 to 4000"),
                (("action", "remove", "box", "../touch", "--why", "x"), "name of the action"),
                (("action", "remove", "box", "nothing", "--why", "x"), "there is no saved action nothing for box"),
                (("do", "box", "../../admin", "--why", "x"), "name of the action"),
                (("do", "box", "touch", "--why", ""), "say why in one line")):
            with self.subTest(words[:4]):
                self.refused(self.m(*words), said, before)
                self.assertEqual(self.seen("window") + self.seen("asked").replace("\r\n", ""), "")
        self.assertIn('refused on other: "action-add a": no administrator access to other', self.log())

    def test_a_server_taken_out_takes_its_actions(self):  # S18
        self.addCleanup(self.readd)
        self.assertEqual(self.save("touch", "touch /tmp/mark").returncode, 0)
        done = root(PC, f"sh {LIB}/local/register.sh remove box")
        self.assertIn("mirilla: the saved actions of box are gone with it", done.stderr)
        self.assertEqual(agent("actions").stdout, "no saved actions\n")

    # Files.
    def test_put_shows_the_difference_and_keeps_owner_mode_and_a_copy(self):  # S19
        self.server("/srv/t/web.conf", "listen 80\nname old\nroot /x\n", mode="640", owner="nobody:nogroup")
        done = self.put("/srv/t/web.conf", "listen 80\nname new\nroot /x\n", why="rename it")
        number = self.number(done)
        self.assertRegex(number, r"^\d{8}-\d{6}-[0-9a-f]{6}$")
        self.assertEqual(done.stdout, f"written on box: /srv/t/web.conf (copy {number}); to go back: mirilla undo box "
                                      f'{number} --why "..."\n')
        self.assertNotIn("name old", done.stdout)
        window = self.seen("window")
        self.assertIn("An agent asks to CHANGE A FILE AS ROOT on box (server, port 22).\n\nFile: /srv/t/web.conf\n"
                      "Why, in its own words: rename it\n", window)
        self.assertIn("It keeps its owner and mode", window)
        self.assertIn("\n1 removed, 1 added (lines).\n\n--- now\n", window)
        self.assertTrue(window.endswith("--- now\n+++ after\n@@ -1,3 +1,3 @@\n listen 80\n-name old\n+name new\n"
                                        " root /x\n"), window)
        asked = self.seen("asked")
        self.assertIn("mirilla: read /srv/t/web.conf on box, to show you the change an agent asks for", asked)
        self.assertIn("mirilla: write /srv/t/web.conf on box", asked)
        self.assertEqual(self.read("/srv/t/web.conf"), "listen 80\nname new\nroot /x\n")
        self.assertEqual(self.stat("/srv/t/web.conf"), "640 nobody:nogroup")
        self.assertEqual(self.read(f"{COPIES}/{number}/old"), "listen 80\nname old\nroot /x\n")
        self.assertEqual(self.stat(f"{COPIES}/{number}/old"), "640 nobody:nogroup")
        self.assertEqual(self.stat(COPIES), "700 root:root")
        self.assertEqual(root(SERVER, "ls -A /srv/t").stdout, "web.conf\n")
        log = self.log()
        self.assertIn(f'approved on box, once: put "/srv/t/web.conf", copy {number}', log)
        self.assertIn('read "/srv/t/web.conf" on box to show the change', log)
        self.assertNotIn("name old", log)
        self.assertNotIn("name new", log)
        time.sleep(1)
        # Not even the hash, which is enough to guess a short secret, and which others can see in a command.
        hashes = [hashlib.sha256(f"listen 80\nname {name}\nroot /x\n".encode()).hexdigest() for name in ("old", "new")]
        everything = root(SERVER, "journalctl -o cat").stdout
        for each in hashes:
            self.assertNotIn(each, everything)
        server_log = root(SERVER, "journalctl -t mirilla-admin -o cat").stdout
        self.assertIn("read /srv/t/web.conf to show a change\n", server_log)
        self.assertIn(f"changed /srv/t/web.conf, copy {number}", server_log)
        record = self.read(f"{COPIES}/{number}/record").split("\n")
        self.assertEqual([record[5], record[1], record[2].split()[:2]], [*hashes, ["file", "640"]])
        # A new file is said to be new, with the mode it gets. No newline at the end is said too.
        number = self.number(self.put("/srv/t/new.conf", "one"))
        window = self.seen("window")
        self.assertIn("This file is NEW: it gets mode 0644, owned by root.", window)
        self.assertTrue(window.endswith("+one\n\\ No newline at end of file\n"), window)
        self.assertEqual((self.read("/srv/t/new.conf"), self.stat("/srv/t/new.conf")), ("one", "644 root:root"))
        self.assertIn("mirilla: write /srv/t/new.conf on box", self.seen("asked"))

    def test_nothing_is_read_or_written_without_the_passwords(self):  # S19
        self.server("/srv/t/a", "sekret\n")
        self.server("/srv/t/unread", "sekret\n")
        before = self.state()
        # Without the first one, what the file holds never reaches this computer's screen.
        for path in ("/srv/t/unread", "/srv/t/new"):
            done = self.put(path, "x\n", passwords="wrong")
            self.refused(done, "did not approve", before)
            self.assertEqual(self.seen("window"), "")
        self.assertNotIn('read "/srv/t/unread"', self.log())
        self.local("x\n")
        root(PC, "echo once > /tmp/answer; rm -f /tmp/window")
        self.refused(agent("put", "box", "/srv/t/a", "/home/dev/new", "--why", "x"), "can ask for the password", before)
        self.assertEqual(self.seen("window"), "")
        for how in ({"passwords": "right,wrong"}, {"answer": "deny"}, {"answer": "window"}):
            with self.subTest(how):
                done = self.put("/srv/t/a", "x\n", **how)
                self.refused(done, "did not approve", before)
                self.assertEqual(done.stderr, UNSEEN)
                self.assertIn("-sekret", self.seen("window"))

    def test_the_caller_learns_nothing_of_the_file(self):  # S19
        root(SERVER, "cd /srv/t; printf 'sekret\\n' > text; printf 'sekret\\0\\n' > binary; printf 'a\\rsekret\\n' > returns; "
                     "ln -s text link; mkdir folder; head -c 204801 /dev/zero | tr '\\0' a > big; echo sekret > one; "
                     "ln one two; mkfifo pipe; echo x > same; mkdir open; chmod 777 open; echo sekret > open/f; "
                     "mkdir theirs; chown nobody theirs; echo sekret > theirs/f; ln -s /srv/t/folder way; "
                     "echo sekret > folder/f; printf '%s\\n' '-----BEGIN OPENSSH PRIVATE KEY-----' sekret > hidden; "
                     "printf 'sekret%20s|\\n' '' > blanks")
        before = self.state()
        for path, why in (("binary", "not text"), ("returns", "not text"), ("link", "link"), ("folder", "not a plain file"),
                          ("big", "larger than 200 KB"), ("one", "hard link"), ("pipe", "not a plain file"),
                          ("same", "nothing would change"), ("open/f", "others than root"),
                          ("theirs/f", "others than root"), ("way/f", "is a link"), ("none/f", "is missing"),
                          ("hidden", "not text"), ("blanks", "long blanks")):
            with self.subTest(path):
                done = self.put("/srv/t/" + path, "x\n")
                self.refused(done, "nothing was written", before)
                self.assertEqual(done.stderr, UNSEEN)
                self.assertNotIn("sekret", self.seen("window"))
                log = self.log().split(f'"put /srv/t/{path}": ')[-1].split("\n")[0]
                self.assertIn(why, log)
        self.assertNotIn("sekret", self.log())

    def test_put_refuses_paths_of_keys_passwords_and_mirilla_before_asking(self):  # S19
        before = self.state()
        secret = ("/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/var/backups/shadow.bak", "/etc/sudoers",
                  "/etc/sudoers.d/x", "/root/.ssh/authorized_keys", "/home/a/.gnupg/x", "/etc/ssh/ssh_host_ed25519_key",
                  "/etc/ssl/private/x.pem", "/srv/t/id_rsa", "/srv/t/x.key", "/etc/mirilla/x", "/var/lib/mirilla/full",
                  "/var/lib/mirilla-admin/.ssh/x", "/var/backups/mirilla/x", "/usr/local/sbin/mirilla-gate",
                  "/proc/1/environ", "/sys/x", "/dev/sda")
        for path, said in [(path, "holds keys or passwords, or is mirilla's: use mirilla admin") for path in secret] + [
                (path, "a full path, written plainly") for path in
                ("srv/t/a", "/srv/t/../a", "/srv/t//a", "//srv/t/a", "/srv/t/./a", "/srv/t/a/", "/", "/srv/t/a\nb",
                 "/srv/t/a\tb", "/srv/t/a\u202eb", "/srv/t/" + "a" * 200)]:
            with self.subTest(path[:40]):
                self.refused(self.put(path, "x\n"), said, before)
                self.assertEqual(self.seen("window") + self.seen("asked").replace("\r\n", ""), "")
        self.refused(self.m("put", "other", "/srv/t/a", "/home/dev/new", "--why", "x"), "no administrator access", before)
        self.refused(self.m("put", "box", "/srv/t/a", "/home/dev/new", "--why", "x\ny"), "say why in one line", before)

    def test_put_refuses_new_content_a_window_cannot_show(self):  # S19
        self.server("/srv/t/a", "old\n")
        before = self.state()
        for content, said in (("a ⇥ b\n", "a window can show for sure"), ("a\r\n", "a window can show for sure"),
                              ("a \u202e\n", "a window can show for sure"), ("a \x1b[8m\n", "a window can show for sure"),
                              ("-----BEGIN RSA PRIVATE KEY-----\n", "holds a private key"),
                              ("a" * 204801, "up to 200 KB")):
            with self.subTest(content[:20]):
                self.refused(self.put("/srv/t/a", content), said, before)
                self.assertEqual(self.seen("window") + self.seen("asked").replace("\r\n", ""), "")
        root(PC, "printf '\\377\\n' > /home/dev/new")
        self.refused(self.m("put", "box", "/srv/t/a", "/home/dev/new", "--why", "x"), "a window can show for sure", before)
        self.refused(self.m("put", "box", "/srv/t/a", "/home/dev/none", "--why", "x"), "No such file", before)
        self.refused(self.m("put", "box", "/srv/t/a", "/dev/zero", "--why", "x"), "not a plain file", before)

    def test_a_tab_is_shown_as_a_sign(self):  # S19
        self.server("/srv/t/a", "one\ttwo\nsame\tline\n")
        self.number(self.put("/srv/t/a", "one two\nsame\tline\n"))
        window = self.seen("window")
        self.assertIn("⇥ stands for a tab.", window)
        self.assertTrue(window.endswith("-one⇥two\n+one two\n same⇥line\n"), window)
        self.assertEqual(self.read("/srv/t/a"), "one two\nsame\tline\n")

    def test_a_window_that_did_not_take_the_whole_text_approves_nothing(self):  # S19
        self.server("/srv/t/a", "old\n")
        before = self.state()
        done = self.put("/srv/t/a", ("x" * 900 + "\n") * 200, answer="blind")
        self.refused(done, "nothing was written", before)

    def test_a_stop_right_after_the_change_keeps_the_copy(self):  # S19
        for name in ("mv", "rm"):
            with self.subTest(name):
                self.server("/srv/t/a", "precious\n")
                number = self.number(self.put("/srv/t/b", "made\n")) if name == "rm" else None
                self.shim(SERVER, name, f'/usr/bin/{name} "$@"; r=$?\n'
                                        'case "$*" in *.mirilla.*/srv/t/a | /srv/t/b) kill -TERM $PPID ;; esac\nexit $r')
                done = self.undo(number) if number else self.put("/srv/t/a", "new\n")
                root(SERVER, f"rm -f /usr/local/sbin/{name}")
                self.assertEqual(done.returncode, 1)
                self.assertIn("it was written, but the last check failed", done.stderr)
                self.assertIn("made\n" if number else "precious\n", root(SERVER, f"cat {COPIES}/*/old").stdout)
                self.assertRegex(self.m("changes", "box").stdout, "in place  /srv/t/" + ("b" if number else "a"))

    def test_no_room_for_the_copy_is_said(self):  # S19
        self.server("/srv/t/a", "old\n")
        root(SERVER, f"mkdir -p {COPIES}; mount -t tmpfs -o nr_inodes=2,mode=700 none {COPIES}")
        try:
            done = self.put("/srv/t/a", "new\n")
        finally:
            root(SERVER, f"umount {COPIES}")
        self.assertIn("nothing was written: the server could not", done.stderr)
        self.assertEqual(self.read("/srv/t/a"), "old\n")

    def test_a_mode_changed_in_between_is_not_written(self):  # S19
        self.server("/srv/t/a", "one\n", mode="600")
        self.local("two\n")
        started = self.start("put", "box", "/srv/t/a", "/home/dev/new", "--why", "x")
        self.until_shown("+two")
        root(SERVER, "chmod 666 /srv/t/a")
        _, errors = started.communicate()
        self.assertEqual((started.returncode, self.read("/srv/t/a")), (1, "one\n"))
        self.assertIn("the file changed since the difference was shown", errors)

    def test_damaged_copies_do_not_hide_the_others(self):  # S19
        self.server("/srv/t/a", "zero\n")
        number = self.number(self.put("/srv/t/a", "one\n"))
        root(SERVER, f"cd {COPIES}; mkdir 20200101-000000-abcdef 20200102-000000-abcdef; "
                     ": > 20200101-000000-abcdef/record; "
                     "printf '!!\\nnew\\nnew\\nx\\nx\\nnew\\n' > 20200102-000000-abcdef/record")
        done = self.m("changes", "box")
        self.assertRegex(done.stdout, rf"^{number}  \S+  in place  /srv/t/a  \(test\)\n2 damaged or not understood\n$")
        root(SERVER, f"echo other > {COPIES}/{number}/old")
        self.assertIn("there is no copy", self.undo(number).stderr)
        self.assertEqual(self.read("/srv/t/a"), "one\n")

    def test_a_write_that_is_cut_is_in_the_log(self):  # S19
        self.server("/srv/t/a", "old\n")
        self.shim(SERVER, "sync", "sleep 5")
        self.local("new\n")
        started = self.start("put", "box", "/srv/t/a", "/home/dev/new", "--why", "x", answer="once")
        for _ in range(150):
            if root(SERVER, "pgrep -f '^sleep 5'", check=False).returncode == 0:
                break
            time.sleep(0.1)
        else:
            self.fail("the write did not start")
        self.assertEqual(agent("admin-stop", "--running").returncode, 0)
        self.assertEqual(started.wait(20), 1)
        self.assertRegex(self.log(), r'cut on box, put "/srv/t/a", copy \S+; mirilla changes box shows if it was written: '
                                     "cut with")
        time.sleep(6)  # what goes on at the server ends before the next test

    def test_put_takes_up_to_400_changed_lines(self):  # S19
        lines = "".join(f"line {n}\n" for n in range(401))
        before = self.state()
        done = self.put("/srv/t/a", lines)
        self.refused(done, "up to 400 changed lines", before)
        self.assertEqual(done.stderr, UNSEEN)
        self.assertIn("401 changed lines", self.log())
        self.number(self.put("/srv/t/a", lines.replace("line 400\n", "")))
        # Many short lines that repeat, all of them others: refused at once, not after a long comparison.
        self.server("/srv/t/b", "".join(f"{n % 300}\n" for n in range(40000)))
        began = time.monotonic()
        self.assertEqual(self.put("/srv/t/b", "".join(f"n{n % 300}\n" for n in range(40000))).stderr, UNSEEN)
        self.assertLess(time.monotonic() - began, 10)
        self.assertIn("at least 80000 changed lines", self.log())

    def test_the_list_says_how_many_older_ones_there_are(self):  # S19
        self.server("/srv/t/a", "zero\n")
        number = self.number(self.put("/srv/t/a", "one\n"))
        root(SERVER, f"cd {COPIES}; for n in $(seq 100000 100201); do mkdir 20000101-000000-$n; "
                     f"cp {number}/record 20000101-000000-$n/; done")
        rows = self.m("changes", "box").stdout.splitlines()
        self.assertEqual((len(rows), rows[0]), (201, "3 older ones are not listed; their copies are kept too"))
        self.assertTrue(rows[-1].startswith(number), rows[-1])

    def test_a_write_whose_caller_is_gone_leaves_nothing_half_done(self):  # S19
        self.server("/srv/t/a", "old\n")
        self.shim(SERVER, "chown", "sleep 4; exit 1")
        self.local("new\n")
        started = self.start("put", "box", "/srv/t/a", "/home/dev/new", "--why", "x", answer="once")
        for _ in range(150):
            if root(SERVER, "pgrep -f '^sleep 4'", check=False).returncode == 0:
                break
            time.sleep(0.1)
        else:
            self.fail("the write did not start")
        self.assertEqual(agent("admin-stop", "--running").returncode, 0)
        started.wait(20)
        time.sleep(6)
        self.assertEqual(root(SERVER, f"ls -A /srv/t; ls {COPIES}").stdout, "a\n")
        self.assertEqual(self.read("/srv/t/a"), "old\n")

    def test_a_file_that_changed_in_between_is_not_written(self):  # S19
        for first, between in (("old\n", "echo theirs > /srv/t/a"), (None, "echo theirs > /srv/t/a"),
                               ("old\n", "rm /srv/t/a")):
            with self.subTest((first, between)):
                root(SERVER, "rm -f /srv/t/a")
                if first:
                    self.server("/srv/t/a", first)
                self.local("mine\n")
                started = self.start("put", "box", "/srv/t/a", "/home/dev/new", "--why", "x")
                self.until_shown("+mine")
                root(SERVER, between)
                out, errors = started.communicate()
                self.assertEqual((started.returncode, out), (1, ""), errors)
                self.assertIn("the file changed since the difference was shown, so nothing was written", errors)
                self.assertEqual(root(SERVER, "cat /srv/t/a", check=False).stdout,
                                 "theirs\n" if between.startswith("echo") else "")
                self.assertEqual(root(SERVER, f"ls -A /srv/t; ls {COPIES} 2>/dev/null; true").stdout.replace("a\n", ""), "")

    def test_a_folder_or_link_swapped_in_between_is_not_followed(self):  # S19
        swaps = ("mv /srv/t /srv/t.was; ln -s /srv/other /srv/t", "rm /srv/t/a; ln -s /srv/other/a /srv/t/a",
                 "chmod 777 /srv/t", "chown nobody /srv/t", "ln /srv/t/a /srv/t/b")
        self.addCleanup(root, SERVER, "rm -rf /srv/t.was")
        for swap in swaps:
            with self.subTest(swap):
                root(SERVER, "rm -rf /srv/t /srv/t.was /srv/other; mkdir /srv/t /srv/other")
                self.server("/srv/t/a", "old\n")
                self.server("/srv/other/a", "old\n")
                self.local("mine\n")
                started = self.start("put", "box", "/srv/t/a", "/home/dev/new", "--why", "x")
                self.until_shown("+mine")
                root(SERVER, swap)
                out, errors = started.communicate()
                self.assertEqual((started.returncode, out), (1, ""), errors)
                self.assertIn("nothing was written", errors)
                self.assertEqual(self.read("/srv/other/a"), "old\n")
                self.assertEqual(root(SERVER, "ls -A /srv/other").stdout, "a\n")
                old = "/srv/t.was/a" if "t.was" in swap else "/srv/other/a" if "ln -s" in swap else "/srv/t/a"
                self.assertEqual(self.read(old), "old\n")
                self.assertEqual(root(SERVER, f"ls {COPIES} 2>/dev/null; true").stdout, "")

    def test_a_write_that_fails_leaves_the_original(self):  # S19
        old, content = ("o" * 100 + "\n") * 60, ("n" * 100 + "\n") * 60
        for full in ("/srv/t", COPIES):
            with self.subTest(full):
                root(SERVER, f"rm -rf {COPIES}; mkdir -p {full}; mount -t tmpfs -o size=8k,mode=700 none {full}")
                try:
                    self.server("/srv/t/a", old)
                    done = self.put("/srv/t/a", content)
                    self.assertEqual((done.returncode, done.stdout), (1, ""), done.stderr)
                    self.assertIn("nothing was written", done.stderr)
                    self.assertEqual(self.read("/srv/t/a"), old)
                    self.assertEqual(root(SERVER, f"ls -A /srv/t; ls {COPIES} 2>/dev/null; true").stdout, "a\n")
                finally:
                    root(SERVER, f"umount {full}")

    def test_undo_goes_back_and_forth(self):  # S19
        self.server("/srv/t/a", "one\n", mode="600", owner="nobody:nogroup")
        first = self.number(self.put("/srv/t/a", "two\n"))
        second = self.number(self.put("/srv/t/a", "three\n"))
        done = self.undo(second)
        back = self.number(done)
        window = self.seen("window")
        self.assertIn(f"An agent asks to UNDO change {second} of a file AS ROOT on box (server, port 22).\n\n"
                      "File: /srv/t/a\nWhy, in its own words: back\n", window)
        self.assertTrue(window.endswith("@@ -1 +1 @@\n-three\n+two\n"), window)
        self.assertIn(f"mirilla: read the copy {second} on box and its file", self.seen("asked"))
        self.assertIn("mirilla: write /srv/t/a on box", self.seen("asked"))
        self.assertEqual((self.read("/srv/t/a"), self.stat("/srv/t/a")), ("two\n", "600 nobody:nogroup"))
        self.number(self.undo(back))  # the undo is a change too
        self.assertEqual(self.read("/srv/t/a"), "three\n")
        # Undoing a new file deletes it, and that can be undone.
        new = self.number(self.put("/srv/t/new", "made\n"))
        gone = self.number(self.undo(new))
        self.assertIn("The file will be DELETED.", self.seen("window"))
        self.assertIn("mirilla: delete /srv/t/new on box", self.seen("asked"))
        self.assertNotEqual(root(SERVER, "test -e /srv/t/new", check=False).returncode, 0)
        self.number(self.undo(gone))
        self.assertEqual((self.read("/srv/t/new"), self.stat("/srv/t/new")), ("made\n", "644 root:root"))
        done = self.m("changes", "box")
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        self.assertIn("An agent asks for the list of files changed on box", self.seen("window"))
        self.assertIn("mirilla: list the changes kept on box", self.seen("asked"))
        rows = done.stdout.splitlines()
        self.assertEqual(len(rows), 7, done.stdout)
        self.assertRegex(done.stdout, rf"(?m)^{first}  \d{{4}}-\d\d-\d\dT\d\d:\d\d:\d\dZ  changed since  /srv/t/a  "
                                      r"\(test\)$")
        self.assertRegex(done.stdout, rf"(?m)^{second}  \S+  in place  /srv/t/a  \(test\)$")
        self.assertRegex(done.stdout, rf"(?m)^{gone}  \S+  not in place  /srv/t/new  \(undo {new}: back\)$")

    def test_undo_refuses_a_file_that_changed_since_unless_anyway(self):  # S19
        self.server("/srv/t/a", "one\n")
        number = self.number(self.put("/srv/t/a", "two\n"))
        self.server("/srv/t/a", "by hand\n", mode="600")
        before = self.state()
        done = self.undo(number)
        self.refused(done, "the file changed since that change, so nothing was done; --anyway", before)
        self.assertEqual(self.seen("window"), "")
        self.assertNotIn("by hand", done.stderr)
        self.refused(self.undo(number, "--anyway", passwords="right,wrong"), "did not approve", before)
        self.number(self.undo(number, "--anyway"))
        self.assertTrue(self.seen("window").startswith(
            "dev\n--anyway: the file CHANGED since that change. What was done to it after it will be LOST.\n"))
        self.assertIn("-by hand\n+one\n", self.seen("window"))
        self.assertEqual((self.read("/srv/t/a"), self.stat("/srv/t/a")), ("one\n", "600 root:root"))

    def test_refused_undo_and_changes(self):  # S19
        number = self.number(self.put("/srv/t/a", "one\n"))
        before = self.state()
        for bad in ("../../etc", "x", number + "x"):
            self.refused(self.undo(bad), "not the id of a copy", before)
            self.assertEqual(self.seen("asked").replace("\r\n", ""), "")
        self.refused(self.undo("20000101-000000-abcdef"), "there is no copy 20000101-000000-abcdef that can be used on box", before)
        for how in ({"passwords": "wrong"}, {"answer": "deny"}):
            with self.subTest(how):
                self.refused(self.undo(number, **how), "did not approve", before)
                done = self.m("changes", "box", **how)
                self.refused(done, "did not approve", before)
        root(PC, "echo once > /tmp/answer")  # an agent that answers the window by itself
        self.refused(agent("changes", "box"), "can ask for the password", before)
        self.refused(self.m("changes", "other"), "no administrator access", before)

    def test_what_the_server_answers_is_not_trusted(self):  # S19
        program = "/usr/local/sbin/mirilla-admin"
        root(SERVER, f"cp -p {program} /root/mirilla-admin.keep")
        self.addCleanup(root, SERVER, f"cp -p /root/mirilla-admin.keep {program}")

        def b(text):
            return base64.b64encode(text.encode()).decode()

        def says(*lines, code=0):
            body = "".join(line + "\n" for line in lines)
            root(SERVER, f"cat > {program}; chmod 755 {program}",
                 input=f"#!/bin/sh\nbase64 -d <<'END'\n{b(body)}\nEND\nexit {code}\n")

        before = self.state()
        for answer in (("nonsense",), ("file 644 0 0", "!!!"), ("file 644 0 0", b("x" * 204801)),
                       ("file 644 0 0", b("a\x1b[2J\n")), ("file rw 0 0", b("x\n"))):
            with self.subTest(answer[0]):
                says(*answer)
                done = self.put("/srv/t/a", "x\n")
                self.refused(done, "nothing was written", before)
                self.assertEqual(done.stderr, UNSEEN)
        root(SERVER, f"printf '#!/bin/sh\\nyes\\n' > {program}")
        self.refused(self.put("/srv/t/a", "x\n"), "nothing was written", before)
        # The path of a copy is held to the same rules as the path of a put.
        for path in ("/etc/shadow", "/srv/t/a\x1b[2J", "relative"):
            says(b(path), "new", "new", "", "file 644 0 0", b("sekret\n"))
            done = self.undo("20000101-000000-abcdef", "--anyway")
            self.refused(done, "nothing was written", before)
            self.assertNotIn("sekret", self.seen("window"))
        number = "20000101-000000-abcdef"
        says(f"{number} 2000-01-01T00:00:00Z {b('/srv/t/a')} {b('x\x1b]0;evil')} yes", "\x1b[2Jrubbish",
             f"{number} 2000-01-01T00:00:00Z {b('/srv/t/a')} {b('fine')} no")
        done = self.m("changes", "box")
        self.assertEqual((done.returncode, done.stdout), (0, f"{number}  2000-01-01T00:00:00Z  changed since  "
                                                             "/srv/t/a  (fine)\n2 damaged or not understood\n"),
                         done.stderr)

    def test_admin_stop_stops_these_too(self):  # S18 S19
        self.assertEqual(self.save("touch", "touch /tmp/mark").returncode, 0)
        self.server("/srv/t/a", "old\n")
        self.local("mine\n")
        before = self.state()
        for words, shown in ((("do", "box", "touch", "--why", "x"), "run the saved action"),
                             (("action", "add", "box", "more", "--why", "x", "true"), "SAVE an action"),
                             (("put", "box", "/srv/t/a", "/home/dev/new", "--why", "x"), "+mine"),
                             (("changes", "box"), "list of files")):
            with self.subTest(shown):
                started = self.start(*words)
                self.until_shown(shown)
                self.assertEqual(agent("admin-stop").returncode, 0)
                out, errors = started.communicate()
                self.assertEqual((started.returncode, out), (1, ""), errors)
                self.assertIn("stopped with mirilla admin-stop", errors)
                self.assertEqual(self.state(), before)
                self.assertNotEqual(root(SERVER, "test -e /tmp/mark", check=False).returncode, 0)

    def test_an_older_service_runs_nothing_of_these(self):  # S18 S19
        # It takes a request with "command" for something to run, so none of these may carry one.
        capture = ("import json, runpy, sys\ntool = runpy.run_path('/opt/mirilla/mirilla')\n"
                   "tool['main'].__globals__['administer'] = lambda service, got=None, **asked: print(json.dumps(asked)) or 0\n"
                   "sys.exit(tool['main'](sys.argv[1:]))")
        for words in (("do", "box", "a", "--why", "x"), ("action", "add", "box", "a", "--why", "x", "reboot"),
                      ("action", "remove", "box", "a", "--why", "x"), ("put", "box", "/x", "/etc/hostname", "--why", "x"),
                      ("changes", "box"), ("undo", "box", "x", "--why", "x")):
            done = dev("python3", "-c", capture, *words)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn('"op"', done.stdout)
            self.assertNotIn('"command"', done.stdout)

    def test_admin_stop_running_cuts_a_saved_action(self):  # S18
        self.addCleanup(root, SERVER, "pkill -x sleep", check=False)
        self.assertEqual(self.save("wait", "echo begun; sleep 30").returncode, 0)
        started = self.start("do", "box", "wait", "--why", "x", answer="once")
        for _ in range(100):
            if root(SERVER, "pgrep -x sleep", check=False).returncode == 0:
                break
            time.sleep(0.1)
        done = agent("admin-stop", "--running")
        self.assertIn("cut the connection of 1 command, on box", done.stdout, done.stderr)
        out, errors = started.communicate(timeout=20)
        self.assertEqual((started.returncode, out), (1, "begun\n"), errors)
        self.assertIn("cut with mirilla admin-stop --running", errors)

    def test_the_server_part_works_with_busybox(self):  # S19
        with open(base.os.path.join(TOOL, "server", "files.sh"), encoding="utf-8") as fh:
            program = fh.read()

        def b(text):
            return base64.b64encode(text.encode()).decode()

        def digest(text):
            return f"$(printf '%s' '{b(text)}' | base64 -d | sha256sum | cut -d' ' -f1)"

        one, two, no, three = (word + "\n" for word in ("one", "two", "no", "three"))

        path, ids = b("/srv/t/a"), ["20000101-000000-00000" + n for n in "123"]
        script = f"""run() {{ sh -c "set -- $1
$(cat /i)" || echo "exit=$?"; }}
cat > /i; mkdir -p /srv/t; printf 'one\\n' > /srv/t/a; chmod 640 /srv/t/a; chown nobody /srv/t/a
run "read {path}"
{{ echo {digest(one)}; echo {digest(two)}; echo two; }} | run "write {path} {ids[0]} {b('why')} 640 65534 0 -"
cat /srv/t/a; stat -c '%a %U' /srv/t/a
{{ echo {digest(one)}; echo {digest(no)}; echo no; }} | run "write {path} {ids[1]} {b('why')} 640 65534 0 -"
{{ echo {digest(two)}; echo {digest(three)}; printf cut; }} | run "write {path} {ids[1]} {b('why')} 640 65534 0 -"
run "kept {ids[0]}"
run list | cut -d' ' -f1,3-
{{ echo {digest(two)}; echo new; }} | run "write {path} {ids[1]} {b('gone')} 640 65534 0 -"
run "read {path}"
{{ echo new; echo {digest(two)}; echo two; }} | run "write {path} {ids[2]} {b('back')} 640 65534 0 {ids[1]}"
cat /srv/t/a; stat -c '%a %u' /srv/t/a; ls -A /srv/t /var/backups/mirilla
"""
        for image in (SERVER, "alpine"):
            with self.subTest(image):
                done = self.box(script, program, image)
                out = done.stdout.split("\n")
                self.assertEqual(out[0].split()[:3], ["file", "640", "65534"], done.stdout + done.stderr)
                self.assertEqual(out[1:5], [b("one\n"), "two", "640 nobody", "exit=10"], done.stderr)
                self.assertEqual(out[5], "exit=12", done.stderr)
                self.assertEqual(out[6:9], [path, out[7], out[0]], done.stderr)
                self.assertEqual(out[9:12], [b("one\n"), out[0], b("two\n")], done.stderr)
                self.assertEqual(out[12], f"{ids[0]} {path} {b('why')} yes", done.stderr)
                self.assertEqual(out[13:15], ["new", ""], done.stderr)
                self.assertEqual(out[15:17], ["two", "640 65534"], done.stderr)
                self.assertEqual([line for line in out[17:] if line],
                                 ["/srv/t:", "a", "/var/backups/mirilla:", ".lock", *ids], done.stderr)

    def test_zz_remove_says_that_the_copies_stay(self):  # S19
        number = self.number(self.put("/srv/t/a", "one\n"))
        self.addCleanup(self.readd)
        self.assertEqual(self.save("touch", "touch /tmp/mark").returncode, 0)
        done = admin.remove()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("mirilla: the copies of the files it changed stay in /var/backups/mirilla (root only)",
                      done.stdout)
        self.assertIn("mirilla: the saved actions of box are gone with it", done.stderr)
        self.assertEqual(self.read(f"{COPIES}/{number}/record").split("\n")[0],
                         base64.b64encode(b"/srv/t/a").decode())

    def test_zzz_setup_remove_takes_the_actions(self):  # S18
        self.assertEqual(self.save("touch", "touch /tmp/mark").returncode, 0)
        done = root(PC, "sh /opt/mirilla/local/setup.sh remove")
        self.assertIn("mirilla: the saved actions are gone too", done.stdout)
        self.assertNotEqual(root(PC, f"test -e {ACTIONS}", check=False).returncode, 0)


if __name__ == "__main__":
    unittest.main()
