"""Alerts: "mirilla watch" tells only what changed. Uses the containers of test_mirilla."""

import json
import time
import unittest

import test_mirilla as base
from test_mirilla import LIB, NET, PC, SERVER, agent, dev, docker, root

STATE = "/home/dev/.local/state/mirilla"
FOUND = STATE + "/watch.json"
UNITS = "/home/dev/.config/systemd/user"
FAILING = "mirilla-test-fail"
# "mirilla watch now" with stand-in answers: {server: {question: [exit code, output]}}, or null for a
# computer that cannot ask.
FAKE = r"""
import json, runpy, subprocess, sys
tool = runpy.run_path("/opt/mirilla/mirilla")
said = json.loads(sys.argv[1])
def ask(name, words, **options):
    if said[name] is None:
        raise tool["Failed"]("the certificate authority does not answer")
    code, out = said[name][" ".join(words)]
    return subprocess.CompletedProcess([], code, out, "")
tool["main"].__globals__["ask"] = ask
tool["main"].__globals__["servers"] = lambda: {name: {} for name in said}
sys.exit(tool["main"](["watch", "now"]))
"""


def status(*lines):
    """What a server's "status" answers, with these lines as what needs attention."""
    text = "".join(line + "\n" for line in lines or ["nothing found"])
    return {"status": [0, f"## needs attention\n{text}\nbox: a system\n"]}


# Whether this computer has a way out, when these files say this. None: there is no such file.
ONLINE = r"""
import builtins, io, json, runpy, sys
says, opened = json.loads(sys.argv[1]), open
def fake(path, *args, **options):
    if path not in says:
        return opened(path, *args, **options)
    if says[path] is None:
        raise FileNotFoundError(path)
    return io.StringIO(says[path])
online = runpy.run_path("/opt/mirilla/watch")["online"]
builtins.open = fake
print(online())
"""


def watch(*words):
    return agent("watch", *words)


def user(script):
    """In the user's own session, as his timer is."""
    return dev("sh", "-c", "export XDG_RUNTIME_DIR=/run/user/$(id -u); " + script)


class Watch(unittest.TestCase):
    ok, shim = base.Mirilla.ok, base.Mirilla.shim

    @classmethod
    def setUpClass(cls):
        base.Mirilla.setUpClass.__func__(cls)

    add = staticmethod(base.Mirilla.add)

    def setUp(self):
        self.assertEqual(self.added.returncode, 0, self.added.stderr)
        root(SERVER, "systemctl reset-failed")
        root(PC, f"rm -rf {STATE} /tmp/notified /tmp/hooked")
        self.now()  # whatever these containers already have wrong is said here, once
        root(PC, "rm -f /tmp/notified")

    def now(self):
        done = watch("now")
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout

    def said(self):
        """The notifications since the last look."""
        return root(PC, "cat /tmp/notified 2>/dev/null; rm -f /tmp/notified").stdout

    def fake(self, **servers):
        done = dev("python3", "-c", FAKE, json.dumps(servers))
        self.assertEqual(done.returncode, 0, done.stderr)
        return self.said()

    def fail_service(self):
        self.addCleanup(root, SERVER, "systemctl reset-failed")
        root(SERVER, f"systemd-run --quiet --unit={FAILING} false; for n in $(seq 50); do "
                     f"systemctl is-failed -q {FAILING} && exit 0; sleep 0.1; done; exit 1")
        return f"box: failed service: {FAILING}.service"

    def written(self):
        """When the state was last written."""
        return root(PC, f"stat -c %y {FOUND} 2>/dev/null || true").stdout

    def test_says_only_what_changes(self):  # S17
        self.assertEqual(self.said(), "")
        line = self.fail_service()
        out = self.now()
        self.assertIn(line, out)
        self.assertEqual(self.said(), f"--app-name=mirilla -- mirilla: new problem {line}\n")
        before = self.written()
        self.now()
        self.assertEqual((self.said(), self.written()), ("", before))  # not said twice, nothing written
        self.assertIn(f"open problems:\n  {line}\n", watch().stdout)
        self.assertRegex(watch().stdout, r"last check: \d{4}-\d\d-\d\d \d\d:\d\d\n")
        root(SERVER, "systemctl reset-failed")
        self.now()
        self.assertEqual(self.said(), f"--app-name=mirilla -- mirilla: solved {line}\n")
        self.assertNotIn(FAILING, watch().stdout)
        self.now()
        self.assertEqual(self.said(), "")
        self.assertEqual(dev("stat", "-c", "%a", STATE).stdout, "700\n")

    def test_a_server_that_does_not_answer_twice_is_a_problem(self):  # S17
        line = self.fail_service()
        self.now()
        self.said()
        root(SERVER, "systemctl stop 'ssh*'")
        self.addCleanup(root, SERVER, "systemctl start ssh.service")
        self.now()
        self.assertEqual(self.said(), "")  # once is not yet a problem
        self.assertIn(line, watch().stdout)  # and what it had is not taken as solved
        self.now()
        self.assertEqual(self.said(), "--app-name=mirilla -- mirilla: new problem box: does not answer\n")
        before = self.written()
        self.now()
        self.assertEqual((self.said(), self.written()), ("", before))
        root(SERVER, "systemctl start ssh.service")
        self.now()
        self.assertEqual(self.said(), "--app-name=mirilla -- mirilla: solved box: does not answer\n")
        # One miss between two answers says nothing.
        root(SERVER, "systemctl stop 'ssh*'")
        self.now()
        root(SERVER, "systemctl start ssh.service")
        self.now()
        root(SERVER, "systemctl stop 'ssh*'")
        self.now()
        self.assertEqual(self.said(), "")

    def test_says_nothing_without_a_network(self):  # S17
        before = self.written()
        docker("network", "disconnect", NET, PC)
        self.addCleanup(docker, "network", "connect", "--alias", "pc", NET, PC, check=False)
        for _ in range(3):
            self.now()
        self.assertEqual((self.said(), self.written()), ("", before))
        docker("network", "connect", "--alias", "pc", NET, PC)
        self.now()
        self.assertEqual(self.said(), "")

    def certificate(self, days):
        """What the server presents on port 443, valid for so many days."""
        root(SERVER, "systemctl stop test-tls 2>/dev/null; openssl req -x509 -newkey rsa:2048 -nodes -subj "
                     f"/CN=example.test -days {days} -keyout /root/key.pem -out /root/cert.pem 2>/dev/null; "
                     "systemd-run --quiet --collect --unit=test-tls openssl s_server -quiet -accept 443 -cert "
                     "/root/cert.pem -key /root/key.pem; for n in $(seq 50); do ss -Htln sport = :443 | grep -q . "
                     "&& exit 0; sleep 0.1; done; exit 1")

    def test_certificates_about_to_expire(self):  # S17
        self.addCleanup(root, SERVER, "systemctl stop test-tls", check=False)
        for words, text in ((("box", "bad_domain"), "not a valid domain"), (("nope", "example.test"), "unknown server"),
                            (("--remove", "box", "example.test"), "is not watched")):
            done = watch("cert", *words)
            self.assertEqual((done.returncode, done.stdout), (1, ""), done.stderr)
            self.assertIn(text, done.stderr)
        self.certificate(13)
        done = watch("cert", "box", "example.test")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("certificate watched: example.test on box\n", watch().stdout)
        self.now()
        self.assertRegex(self.said(), r"mirilla: new problem box: certificate of example\.test expires on \d{4}-\d\d-\d\d\n")
        self.now()
        self.assertEqual(self.said(), "")
        self.certificate(16)  # renewed
        self.now()
        self.assertIn("mirilla: solved box: certificate of example.test expires on", self.said())
        # A certificate that cannot be read is a problem after two checks.
        root(SERVER, "systemctl stop test-tls")
        self.now()
        self.assertEqual(self.said(), "")
        self.now()
        self.assertIn("mirilla: new problem box: no certificate for example.test could be read\n", self.said())
        # Taken out of the list, its problem goes without a word.
        self.assertEqual(watch("cert", "--remove", "box", "example.test").returncode, 0)
        self.now()
        self.assertEqual(self.said(), "")
        self.assertNotIn("example.test", watch().stdout)

    def test_runs_the_program_of_the_user_with_the_text(self):  # S17
        dev("sh", "-c", "printf '#!/bin/sh\\ncat >> /tmp/hooked\\n' > ~/hook; chmod 755 ~/hook; echo x > ~/plain")
        self.addCleanup(watch, "hook", "--remove")
        for program in ("/home/dev/plain", "/home/dev/nothing"):
            done = watch("hook", program)
            self.assertEqual(done.returncode, 1, done.stdout)
            self.assertIn("not a program that can run", done.stderr)
        done = dev("sh", "-c", "cd && /opt/mirilla/mirilla watch hook ./hook")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("program: /home/dev/hook\n", watch().stdout)
        line = self.fail_service()
        self.now()
        self.assertEqual(root(PC, "cat /tmp/hooked").stdout, f"mirilla: new problem\n{line}\n")
        self.assertEqual(watch("hook", "--remove").returncode, 0)
        self.assertNotIn("program:", watch().stdout)
        root(SERVER, "systemctl reset-failed")
        self.now()
        self.assertEqual(root(PC, "cat /tmp/hooked").stdout, f"mirilla: new problem\n{line}\n")

    def test_what_could_not_be_said_is_tried_again(self):  # S17
        line = self.fail_service()
        root(PC, "cp -p /usr/bin/notify-send /root/notify-send; printf '#!/bin/sh\\nexit 1\\n' > /usr/bin/notify-send")
        self.addCleanup(root, PC, "cp -p /root/notify-send /usr/bin/notify-send")
        done = watch("now")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("notify-send failed", done.stderr)
        self.assertIn(line, watch().stdout)
        root(PC, "cp -p /root/notify-send /usr/bin/notify-send")
        self.now()
        self.assertIn(f"mirilla: new problem {line}\n", self.said())
        self.now()
        self.assertEqual(self.said(), "")

    def test_the_program_that_failed_is_tried_again_alone(self):  # S17
        dev("sh", "-c", "printf '#!/bin/sh\\n[ -e /tmp/away ] && exit 1\\ncat >> /tmp/hooked\\n' > ~/hook; chmod 755 ~/hook")
        self.assertEqual(watch("hook", "/home/dev/hook").returncode, 0)
        self.addCleanup(watch, "hook", "--remove")
        self.addCleanup(root, PC, "rm -f /tmp/away")
        root(PC, "touch /tmp/away")
        problem = status("failed service: a.service")
        self.assertIn("new problem box: failed service: a.service", self.fake(box=problem))
        root(PC, "rm /tmp/away")
        self.assertEqual(self.fake(box=problem), "")  # the desktop already said it
        self.assertEqual(root(PC, "cat /tmp/hooked").stdout, "mirilla: new problem\nbox: failed service: a.service\n")
        self.fake(box=problem)
        self.assertEqual(root(PC, "wc -l < /tmp/hooked").stdout.strip(), "2")

    def test_a_damaged_file_does_not_stop_the_alerts(self):  # S17
        problem = status("failed service: a.service")
        for text in ("", '{"problems": {', "[]", "null", '{"problems": {"x": 1}}', '{"told": []}', "[" * 60000):
            with self.subTest(text[:30]):
                self.fake(box=problem)
                root(PC, f"cat > {FOUND}", input=text)
                self.assertIn("new problem box: failed service: a.service", self.fake(box=problem))
                self.assertEqual(self.fake(box=problem), "")
        settings = STATE + "/watch-settings.json"
        for text in ("", "null", '{"certs": [["box"]]}', '{"certs": [], "hook": 5}'):
            with self.subTest(text):
                root(PC, f"rm -f {settings}.damaged; cat > {settings}; chown dev: {settings}", input=text)
                said = self.fake(box=problem)
                self.assertIn("the settings of the alerts were damaged: set your certificates and your program again", said)
                self.assertEqual(self.fake(box=problem), "")  # once
                self.assertEqual(root(PC, f"cat {settings}.damaged").stdout, text)
                root(PC, f"rm {settings}.damaged")
                self.assertIn("solved the settings of the alerts were damaged", self.fake(box=problem))

    def test_a_system_without_ipv6_can_be_offline(self):  # S17
        head = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
        way_out = head + "eth0 00000000 0100A8C0 0003 0 0 0 00000000 0 0 0\n"
        for four, six, expected in ((head, None, "False"), (way_out, None, "True"), (None, None, "True"),
                                    (head, "", "False")):
            with self.subTest(four=four, six=six):
                done = dev("python3", "-c", ONLINE, json.dumps({"/proc/net/route": four, "/proc/net/ipv6_route": six}))
                self.assertEqual(done.stdout, expected + "\n", done.stderr)

    def test_an_endless_answer_is_cut(self):  # S17
        self.shim(PC, "ssh", "printf '## needs attention\\n'; exec yes 'failed service: flood'")
        for _ in range(2):  # with little memory, so holding it whole would end the check
            done = dev("sh", "-c", "ulimit -v 1500000; exec timeout 30 /opt/mirilla/mirilla watch now")
            self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("box: does not answer", self.said())

    def test_a_known_problem_past_the_limit_is_not_solved(self):  # S17
        self.fake(box=status("failed service: known.service"))
        many = [f"failed service: s{n:02}.service" for n in range(40)]
        said = self.fake(box=status(*many, "failed service: known.service"))
        self.assertIn("new problems", said)
        self.assertNotIn("solved", said)
        self.assertIn("known.service", watch().stdout)
        self.assertEqual(self.fake(box=status(*reversed(many), "failed service: known.service")), "")

    def test_two_checks_at_once_say_it_once(self):  # S17
        line = self.fail_service()
        done = dev("sh", "-c", "/opt/mirilla/mirilla watch now >/dev/null & /opt/mirilla/mirilla watch now >/dev/null; wait")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.said(), f"--app-name=mirilla -- mirilla: new problem {line}\n")

    def test_what_a_server_says_is_cut_and_cleaned(self):  # S17
        hostile = "failed service: <b>x</b> & \x1b[31mred\x07\t\u202eend a\\nb " + "y" * 500
        text = self.fake(box=status(hostile))
        line = text.split("new problem ", 1)[1].rstrip("\n")
        self.assertNotRegex(line, "[<>&\x00-\x1f\x7f-\x9f\u202e]")
        self.assertIn("a\\\\nb", line)  # doubled for notify-send
        self.assertTrue(line.startswith("box: failed service: ‹b›x‹/b› ＆ "), line)
        self.assertLess(len(line), 220)
        self.assertIn("a\\nb", watch().stdout)
        text = self.fake(box=status(*(f"failed service: s{n:02}.service" for n in range(200))))
        self.assertIn("new problem", text)
        notification = text.split("--app-name=mirilla -- mirilla: new problems ")[1].split("--app-name")[0].splitlines()
        self.assertEqual(len(notification), 11, notification)
        self.assertRegex(notification[-1], r"and \d+ more: mirilla watch")
        self.assertIn("more problems than are listed", watch().stdout)
        self.assertLess(len(watch().stdout.splitlines()), 45)

    def test_a_figure_that_moves_is_the_same_problem(self):  # S17
        first = self.fake(box=status("disk /: 91% of its space used", "high load: 5.00 over the last 15 minutes, with 4 "
                                     "processors", "low memory: 8% available"))
        self.assertIn("disk /: 91%", first)
        self.assertEqual(self.fake(box=status("disk /: 95% of its space used", "high load: 9.10 over the last 15 "
                                              "minutes, with 4 processors", "low memory: 3% available")), "")
        self.assertIn("disk /: 95% of its space used", watch().stdout)
        self.assertIn("new problem box: disk /data: 91%", self.fake(box=status(
            "disk /: 95% of its space used", "disk /data: 91% of its space used", "high load: 9.10 over the last 15 "
            "minutes, with 4 processors", "low memory: 3% available")))

    def test_what_nobody_looked_at_is_not_solved(self):  # S17
        problems = ("disk /: 91% of its space used", "disk /: 92% of its inodes used", "failed service: a.service",
                    "clock not synchronised")
        self.assertIn("new problem", self.fake(box=status(*problems)))
        self.assertEqual(self.fake(box=status("not checked: disk space", "not checked: disk inodes",
                                              "not checked: failed services", "not checked: clock")), "")
        said = self.fake(box=status("not checked: disk inodes"))
        self.assertIn("solved", said)
        self.assertNotIn("inodes", said)
        self.assertIn("a.service", said)

    def test_a_computer_that_cannot_ask_says_it_and_blames_no_server(self):  # S17
        line = "box: failed service: a.service"
        self.fake(box=status("failed service: a.service"))
        self.assertEqual(self.fake(box=None), "")
        self.assertEqual(self.fake(box=None), "--app-name=mirilla -- mirilla: new problem this computer cannot ask "
                                              "its servers: the certificate authority does not answer\n")
        self.assertIn(line, watch().stdout)
        self.assertEqual(self.fake(box=None), "")
        said = self.fake(box=status("failed service: a.service"))
        self.assertIn("solved this computer cannot ask", said)
        self.assertNotIn(line, said)

    def test_a_problem_of_silence_is_not_solved_until_there_is_an_answer(self):  # S17
        down = {"status": [255, ""]}
        self.assertEqual(self.fake(box=down), "")
        self.assertIn("new problem box: does not answer", self.fake(box=down))
        # A check that this computer could not make comes between: the server still does not answer.
        self.assertEqual(self.fake(box=None), "")
        self.assertEqual(self.fake(box=down), "")
        self.assertIn("box: does not answer", watch().stdout)
        # The same for a certificate that could not be read, while its server is away for a check.
        self.assertEqual(watch("cert", "box", "example.test").returncode, 0)
        self.addCleanup(watch, "cert", "--remove", "box", "example.test")
        unread = {**status(), "cert example.test": [1, ""]}
        self.assertIn("solved box: does not answer", self.fake(box=unread))
        self.assertIn("new problem box: no certificate", self.fake(box=unread))
        self.assertEqual(self.fake(box=down), "")
        self.assertEqual(self.fake(box=unread), "")
        self.assertIn("no certificate for example.test", watch().stdout)

    def test_an_answer_without_its_first_part_is_no_answer(self):  # S17
        self.fake(box=status("failed service: a.service"))
        for code, output in ((2, ""), (255, "## needs attention\nnothing found\n\n")):
            with self.subTest(code):
                self.fake(box=status("failed service: a.service"))
                self.assertEqual(self.fake(box={"status": [code, output]}), "")
                self.assertIn("does not answer", self.fake(box={"status": [code, output]}))

    def test_an_expired_certificate_and_a_server_taken_out(self):  # S17
        self.assertEqual(watch("cert", "box", "example.test").returncode, 0)
        self.addCleanup(watch, "cert", "--remove", "box", "example.test")
        answers = {**status(), "cert example.test": [0, "subject=CN = x\nnotAfter=Jan  2 12:00:00 2020 GMT\n"]}
        self.assertIn("box: certificate of example.test expired on 2020-01-02", self.fake(box=answers))
        # A certificate taken out is not said again, also while its server cannot be asked.
        self.assertEqual(watch("cert", "--remove", "box", "example.test").returncode, 0)
        self.assertEqual(self.fake(box=None), "")
        self.assertNotIn("example.test", watch().stdout)
        self.assertEqual(watch("cert", "box", "example.test").returncode, 0)
        # A server that is not in the list any more takes its problems with it, without a word.
        self.assertEqual(self.fake(), "")
        self.assertIn("open problems: none", watch().stdout)

    def test_on_and_off(self):  # S17
        self.addCleanup(watch, "off")
        self.assertIn("watch: off", watch().stdout)
        for every in ("4", "1441"):
            done = watch("on", "--every", every)
            self.assertEqual((done.returncode, done.stdout), (1, ""), done.stderr)
            self.assertIn("--every goes from 5 to 1440 minutes", done.stderr)
        root(PC, "mv /etc/mirilla/ca.pub /etc/mirilla/ca.pub.away")
        try:
            done = watch("on")
        finally:
            root(PC, "mv /etc/mirilla/ca.pub.away /etc/mirilla/ca.pub")
        self.assertIn("run mirilla setup first", done.stderr)
        self.assertEqual(dev("sh", "-c", f"ls {UNITS}/mirilla*").stdout, "")

        for every, words in (("15", []), ("5", ["--every", "5"]), ("1440", ["--every", "1440"])):
            done = watch("on", *words)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn(f"watch: on, every {every} minutes\n", watch().stdout)
            shown = user("systemctl --user show mirilla-watch.timer -p ActiveState -p TimersMonotonic").stdout
            self.assertIn("ActiveState=active\n", shown)
            self.assertIn({"15": "15min", "5": "5min", "1440": "1d"}[every], shown)
        self.assertIn(f"ExecStart=/usr/bin/python3 -I {LIB}/mirilla watch now\n",
                      dev("cat", f"{UNITS}/mirilla-watch.service").stdout)
        self.assertIn("timers.target.wants/mirilla-watch.timer", dev("find", UNITS, "-type", "l").stdout)
        # The timer's own service, in the user's manager, says what changed.
        line = self.fail_service()
        done = user("systemctl --user start mirilla-watch.service")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.said(), f"--app-name=mirilla -- mirilla: new problem {line}\n")
        # Nothing stays running between checks.
        self.assertEqual(root(PC, "pgrep -f 'mirilla watch'", check=False).stdout, "")

        for _ in range(2):
            done = watch("off")
            self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(dev("sh", "-c", f"ls {UNITS}/mirilla* {UNITS}/*.wants/mirilla*").stdout, "")
        self.assertIn("ActiveState=inactive", user("systemctl --user show mirilla-watch.timer -p ActiveState").stdout)
        self.assertIn("watch: off", watch().stdout)

    def test_off_says_when_the_timer_goes_on(self):  # S17
        self.addCleanup(watch, "off")
        self.assertEqual(watch("on").returncode, 0)
        self.shim(PC, "systemctl", "echo 'Failed to connect to bus' >&2; exit 1")
        for words in (("watch", "off"), ("setup", "--remove")):
            done = agent(*words)
            self.assertEqual((done.returncode, done.stdout), (1, ""), done.stderr)
            self.assertIn("the alerts could not be turned off: Failed to connect to bus", done.stderr)
        root(PC, "rm /usr/local/sbin/systemctl")
        self.assertIn("watch: on", watch().stdout)
        self.assertEqual(watch("off").stdout, "watch is off\n")

    def test_the_timer_uses_the_folder_of_the_user_as_it_is_written(self):  # S17
        self.addCleanup(root, PC, "rm -rf /tmp/odd*")
        self.addCleanup(watch, "off")
        folder = '/tmp/odd "a" \\b %d'
        done = dev("env", "XDG_STATE_HOME=" + folder, "/opt/mirilla/mirilla", "watch", "on")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.fail_service()
        self.assertEqual(user("systemctl --user start mirilla-watch.service").returncode, 0)
        self.assertEqual(dev("test", "-e", folder + "/mirilla/watch.json").returncode, 0)

    def test_zz_setup_remove_turns_the_alerts_off(self):  # S17
        self.assertEqual(watch("on").returncode, 0)
        self.addCleanup(root, PC, base.SETUP)
        done = agent("setup", "--remove")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("watch is off", done.stdout)
        self.assertEqual(dev("sh", "-c", f"ls {UNITS}/mirilla* {UNITS}/*.wants/mirilla*").stdout, "")
        self.assertIn("ActiveState=inactive", user("systemctl --user show mirilla-watch.timer -p ActiveState").stdout)


if __name__ == "__main__":
    unittest.main()
