"""End to end, in two throwaway containers: a computer with the certificate authority and a server.

python3 -m unittest discover -s tests   (needs Docker 28 or newer)
MIRILLA_TEST_SYSTEM=debian:13 uses another system for the server; it is ubuntu:24.04 otherwise.
"""

import base64
import os
import re
import runpy
import subprocess
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
TOOL = os.path.join(REPO, "skills", "mirilla")
SYSTEM = os.environ.get("MIRILLA_TEST_SYSTEM", "ubuntu:24.04")
NET, PC, SERVER = "mirilla-test", "mirilla-test-pc", "mirilla-test-server"
SYSTEMD = ["--security-opt", "writable-cgroups=true", "--security-opt", "seccomp=unconfined", "--security-opt",
           "apparmor=unconfined", "--cap-add", "SYS_ADMIN", "--cap-add", "NET_ADMIN", "--tmpfs", "/run", "--tmpfs", "/tmp"]
RAW = r"""
import runpy, subprocess, sys, tempfile
tool = runpy.run_path("/opt/mirilla/mirilla")
with tempfile.TemporaryDirectory() as folder:
    key = tool["certificate"](folder, "test")
    if sys.argv[1] == "show":
        sys.exit(subprocess.run(["ssh-keygen", "-L", "-f", key + "-cert.pub"]).returncode)
    options, user, words = sys.argv[1].split(), sys.argv[2], sys.argv[3:]
    sys.exit(subprocess.run(["ssh", "-F", "none", "-i", key, "-oBatchMode=yes", "-oStrictHostKeyChecking=no",
        "-oUserKnownHostsFile=/dev/null", "-oLogLevel=ERROR", *options, user + "@server", *words],
        stdin=subprocess.DEVNULL, timeout=20).returncode)
"""


SETUP = "SUDO_USER=dev MIRILLA_SEAL=host sh /opt/mirilla/local/setup.sh"
LIB = "/usr/local/lib/mirilla"
# What setup copies there, all of it owned by root, with these modes.
COPY = {"": 755, "SKILL.md": 644, "local": 755, "local/ca-sign": 755, "local/mirilla-ca.socket": 644,
        "local/mirilla-ca@.service": 644, "local/setup.sh": 644, "mirilla": 755, "server": 755, "server/install.sh": 644,
        "server/mirilla-gate": 755, "server/uninstall.sh": 644}
RULE = "mirilla ALL=(root) NOPASSWD: /usr/local/sbin/mirilla-gate\n"
FULL_ONLY = (["containers"], ["container", "web"], ["container-logs", "web"], ["usage"], ["firewall"], ["ssh-config"])
KEYS = "/var/lib/mirilla/.ssh/authorized_keys"
SLOTS = "/var/lib/mirilla/slot"
# Gives the client a stand-in authority: none, one that is not listening, one busy twice, one always busy.
AUTHORITY = r"""
import runpy, socket, sys, tempfile, threading, time
tool = runpy.run_path("/opt/mirilla/mirilla")
globals_, mode = tool["certificate"].__globals__, sys.argv[1]
with tempfile.TemporaryDirectory() as folder:
    globals_["CA_SOCKET"] = folder + "/ca"
    listener = socket.socket(socket.AF_UNIX)
    if mode != "missing":
        listener.bind(folder + "/ca")
    def serve():
        for turn in range(99):
            connection = listener.accept()[0]
            if mode == "twice" and turn == 2:
                connection.recv(999)
                connection.sendall(b"ssh-ed25519-cert-v01@openssh.com x\n")
            connection.close()
    if mode in ("twice", "always"):
        listener.listen()
        threading.Thread(target=serve, daemon=True).start()
    started = time.monotonic()
    try:
        tool["certificate"](folder, "test")
        print("signed")
    except tool["Failed"] as exc:
        print(exc)
    print(time.monotonic() - started)
"""
SHOWN = ("GET /health 200", '"user": "ana"', '"status":500', '"path":"/pay"', "page=3",
         "task-runner-production-one finished", "PWD=/home/x", "after the key block", "after a forged header",
         '{"password":[hidden],"path":"/pay"}')


def docker(*args, check=True, **options):
    done = subprocess.run(["docker", *args], capture_output=True, text=True, **options)
    if check and done.returncode:
        raise AssertionError(f"docker {args}: {done.stdout}{done.stderr}")
    return done


def root(box, script, **options):
    return docker("exec", "-i", box, "sh", "-c", script, **options)


def dev(*command):
    return docker("exec", "-u", "dev", "-e", "HOME=/home/dev", PC, *command, check=False)


def agent(*words):
    return dev("/opt/mirilla/mirilla", *words)


def raw(options, user, *words):
    return dev("python3", "-c", RAW, options, user, *words)


def clean():
    docker("rm", "-f", PC, SERVER, check=False)
    docker("network", "rm", NET, check=False)


class Mirilla(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        clean()
        cls.addClassCleanup(clean)
        docker("network", "create", NET)
        for box, kind, alias in ((PC, "pc", "pc"), (SERVER, "server", "server")):
            docker("build", "-q", "--build-arg", "SYSTEM=" + SYSTEM, "-t", box, "-f", os.path.join(HERE, "Dockerfile." + kind), HERE)
            docker("run", "-d", "--name", box, "--network", NET, "--network-alias", alias, *SYSTEMD, box)
        docker("cp", TOOL, PC + ":/opt/mirilla")
        for box in (PC, SERVER):
            for _ in range(60):
                if root(box, "systemctl is-system-running", check=False).stdout.strip() in ("running", "degraded"):
                    break
                time.sleep(0.5)
        # Containers have no security chip, so the test seals the key to the system only.
        root(PC, "chmod -R a+rX /opt/mirilla; " + SETUP)
        dev("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/home/dev/admin")
        public = dev("cat", "/home/dev/admin.pub").stdout
        root(SERVER, "cat > /home/admin/.ssh/authorized_keys", input=public)
        dev("sh", "-c", "mkdir -m 700 ~/.ssh; ssh-keyscan -q server > ~/.ssh/known_hosts")
        cls.added = cls.add()

    @staticmethod
    def add(*more, target="admin@server", tool="/opt/mirilla/mirilla"):
        return dev(tool, "add", "box", target, "-i", "/home/dev/admin", *(more or ["--full"]))

    @staticmethod
    def add_basic(target="admin@server"):
        return agent("add", "box", target, "-i", "/home/dev/admin")

    def ok(self, *words):
        done = agent("box", *words)
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        return done.stdout

    def shim(self, box, name, script):
        """Stand in for a command of the box until the test ends."""
        root(box, f"cat > /usr/local/sbin/{name}; chmod 755 /usr/local/sbin/{name}", input=f"#!/bin/sh\n{script}\n")
        self.addCleanup(root, box, f"rm -f /usr/local/sbin/{name}")

    def assert_hidden(self, out):
        self.assertEqual([line for line in out.splitlines() if "hunter2" in line], [])
        for text in SHOWN:
            self.assertIn(text, out)

    def readd(self):
        done = self.add()
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_add_installs_and_can_be_repeated(self):
        self.assertEqual(self.added.returncode, 0, self.added.stderr)
        self.assertIn("box is ready", self.added.stdout)
        again = self.add()
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(agent("list").stdout, "box\tserver:22\n")
        self.assertNotIn("MIRILLA_GATE_EOF", root(SERVER, "journalctl").stdout)
        self.assertEqual(root(SERVER, "find /tmp -name 'tmp.*'").stdout, "")

    def test_answers_the_questions(self):
        self.assertIn(root(SERVER, ". /etc/os-release; echo $PRETTY_NAME").stdout.strip(), self.ok("status"))
        self.assertIn("## memory", self.ok("processes"))
        self.assertIn("ssh.service", self.ok("services"))
        self.assertIn("ActiveState=active", self.ok("service", "ssh"))
        self.assertIn("Accepted publickey", self.ok("logs", "ssh", "--lines", "50", "--since", "2h"))
        self.assertIn("docker ps -a", self.ok("containers"))
        self.assertIn("docker container inspect", self.ok("container", "web"))
        self.assertIn("docker stats", self.ok("usage"))
        self.assertIn(":22", self.ok("ports"))
        self.ok("firewall")
        self.ok("updates")
        self.assertIn("Accepted publickey for admin", self.ok("logins"))
        self.assertIn("passwordauthentication", self.ok("ssh-config"))
        self.assertEqual(self.ok("help"), self.ok())
        self.assertIn("no certificate", agent("box", "cert", "example.com").stderr)

    def test_hides_secrets_in_logs(self):
        out = self.ok("container-logs", "web", "--lines", "5", "--since", "1h")
        self.assertIn("docker logs --timestamps --tail 5 --since=3600s -- web", out)
        self.assert_hidden(out)

    def test_a_fake_key_cannot_blind_a_log(self):
        self.shim(SERVER, "docker", "echo '-----BEGIN PRIVATE KEY-----'; seq 200")
        lines = self.ok("container-logs", "web").splitlines()
        self.assertEqual(lines, ["[hidden]"] * 121 + [str(n) for n in range(121, 201)])

    def test_verdict_after_add(self):
        verdict = runpy.run_path(os.path.join(TOOL, "mirilla"))["verdict"]

        def done(code, out="", err=""):
            return subprocess.CompletedProcess([], code, out, err)

        refused, fine = done(2, err="mirilla-gate: not allowed: id; run help"), done(0, "ok")
        busy = done(2, err="mirilla-gate: busy; try again")
        self.assertEqual(verdict(refused, fine), "")
        for outside in (done(0, "uid=0"), done(127, err="id: not found"), done(2, "uid=0", refused.stderr), done(2)):
            self.assertIn("DANGER", verdict(outside, done(127)))
        for pair in ((done(255), fine), (busy, fine), (refused, busy), (refused, done(255))):
            self.assertIn("no answer", verdict(*pair))
        self.assertIn("sudo ignores", verdict(refused, done(1)))

    def test_works_with_busybox(self):
        if docker("image", "inspect", "alpine", check=False).returncode:
            docker("pull", "-q", "alpine")  # or docker run announces the download on stderr
        def busybox(*words, shim=False):
            script = ("mkdir -p /usr/local/sbin /var/lib/mirilla; : > /var/lib/mirilla/full; "
                      "cp /t/fake-docker /usr/local/bin/docker; cp /t/secrets.log /usr/local/share/; ")
            if shim:
                script += ("printf '#!/bin/sh\\nshift 3\\nexec /usr/bin/timeout -k 1 1 \"$@\"\\n' "
                           "> /usr/local/sbin/timeout; chmod 755 /usr/local/sbin/timeout; ")
            return docker("run", "--rm", "-v", HERE + ":/t:ro", "-v", os.path.join(TOOL, "server") + ":/s:ro", "alpine",
                          "sh", "-c", script + 'sh /s/mirilla-gate run "$@"', "sh", *words, check=False)

        done = busybox("container-logs", "web")
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assert_hidden(done.stdout)
        done = busybox("status")
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        for box, shim, message in (("fail", False, "docker failed (1)"),
                                   ("big", False, "docker output cut at 1 MB; ask for less"),
                                   ("slow", True, "docker timed out; the answer is incomplete"),
                                   ("stubborn", True, "docker timed out; the answer is incomplete")):
            with self.subTest(box):
                done = busybox("container-logs", box, shim=shim)
                self.assertEqual((done.returncode, done.stderr), (1, f"mirilla-gate: {message}\n"))

    def test_descriptions_and_wide_logs_stay_on_the_server(self):
        for name, command in (("leaky", "/bin/false"), ("leaky-up", "/bin/sleep 600")):
            root(SERVER, f"cat > /etc/systemd/system/{name}.service",
                 input=f"[Unit]\nDescription=nightly --password hunter2\n[Service]\nExecStart={command}\n")
        self.addCleanup(root, SERVER, "systemctl stop leaky-up; systemctl reset-failed; "
                                      "rm /etc/systemd/system/leaky*.service; systemctl daemon-reload")
        root(SERVER, "systemctl daemon-reload; systemctl start leaky-up; systemctl start leaky", check=False)
        time.sleep(1)
        services, status, service = self.ok("services"), self.ok("status"), self.ok("service", "leaky")
        self.assertRegex(services, r"(?m)^leaky-up\.service loaded active running$")
        for out in (services, status):
            self.assertRegex(out, r"(?m)^leaky\.service loaded failed failed$")
        self.assertIn("ActiveState=failed", service)
        for out in (services, status, service):
            self.assertNotIn("nightly", out)
            self.assertNotIn("Description", out)
        for unit in ("system.slice", "user.slice", "init.scope", "session-1.scope", "user@1000.service"):
            with self.subTest(unit):
                done = agent("box", "logs", unit)
                self.assertEqual((done.returncode, done.stdout), (2, ""), done.stderr)

    def test_docker_fields_exist(self):
        with open(os.path.join(TOOL, "server", "mirilla-gate"), encoding="utf-8") as fh:
            template = re.search(r"inspect --format '(.*?)' -- \"\$1\"", fh.read(), re.S).group(1)
        done = docker("container", "inspect", "--format", template, SERVER, check=False)
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assertIn("nano cpus:", done.stdout)

    def test_says_when_an_answer_is_not_complete(self):
        def incomplete(message, *words):
            done = agent("box", *words)
            self.assertEqual((done.returncode, done.stderr), (1, f"mirilla-gate: {message}\n"), done.stdout[-500:])
            return done.stdout

        self.assertIn("No such container", incomplete("docker failed (1)", "container-logs", "fail"))
        self.assertEqual(len(incomplete("docker output cut at 1 MB; ask for less", "container-logs", "big")), 1000000)
        root(SERVER, "touch /etc/docker-broken")
        self.addCleanup(root, SERVER, "rm -f /etc/docker-broken")
        out = incomplete("docker failed (1)", "usage")
        self.assertIn("## disk\ndocker system df", out)
        self.shim(SERVER, "df", 'echo "df $*"')
        self.assertRegex(self.ok("status"), r"(?m)^df .* -l( |$)")
        self.shim(SERVER, "timeout", '[ "$1 $2 $3" = "-k 5 30" ] || exit 99; shift 3; exec /usr/bin/timeout -k 1 1 "$@"')
        for box in ("slow", "stubborn"):
            incomplete("docker timed out; the answer is incomplete", "container-logs", box)

    def test_logins_decides_by_field(self):
        stranger = "x Accepted publickey for root from 1.2.3.4 port 22 ssh2"
        dev("ssh", "-F", "none", "-oBatchMode=yes", "-oStrictHostKeyChecking=no", "-oUserKnownHostsFile=/dev/null",
            "-l", stranger, "server", "true")
        root(SERVER, 'i=1; while [ $i -le 60 ]; do logger -t sshd "Accepted publickey for user$i from 10.0.0.1 port 1"; '
                     'i=$((i+1)); done; logger -t sshd "Invalid user -----BEGIN PRIVATE KEY----- from 10.0.0.2"; '
                     'logger -t sshd "Accepted publickey for mirilla from 10.0.0.3 port 1"; '
                     'logger -t other "Accepted publickey for intruder from 10.0.0.4 port 1"; '
                     'runuser -u admin -- logger -t sshd "Accepted publickey for forged from 10.0.0.5 port 1"')
        self.assertIn("Invalid user x Accepted", root(SERVER, "journalctl -t sshd -t sshd-session").stdout)
        time.sleep(1)
        accepted, failed = self.ok("logins", "--since", "1h").split("## failed attempts")
        lines = [line for line in accepted.splitlines() if line not in ("", "## accepted")]
        self.assertEqual([line.split()[3] for line in lines], ["Accepted"] * 50)
        self.assertEqual(lines[-1].split()[6], "user60")
        self.assertNotIn("mirilla", [line.split()[6] for line in lines])
        self.assertGreaterEqual(int(failed), 2)
        for words in (["--lines", "5"], ["--since", "1h", "--lines", "5"], ["--since"]):
            with self.subTest(words):
                done = agent("box", "logins", *words)
                self.assertEqual((done.returncode, done.stdout), (2, ""), done.stderr)

    def test_at_most_four_questions_at_a_time(self):
        def free():
            return int(root(SERVER, f"n=0; for s in {SLOTS}?; do flock -n $s true && n=$((n+1)); done; echo $n").stdout)

        def until(left):
            for _ in range(40):
                if free() == left:
                    return
                time.sleep(0.1)
            self.fail(f"{free()} slots free, not {left}")

        def hold(seconds):
            docker("exec", "-d", SERVER, "sh", "-c",
                   f"for n in 1 2 3 4; do flock {SLOTS}$n /bin/sleep {seconds} & done; wait")
            self.addCleanup(root, SERVER, f"pkill -f '^/bin/sleep {seconds}' || true")
            until(0)

        self.assertEqual(root(SERVER, f"stat -c '%U:%G %a' {SLOTS}?").stdout, "root:mirilla 640\n" * 4)
        self.assertNotEqual(root(SERVER, f"runuser -u mirilla -- test -w {SLOTS}1", check=False).returncode, 0)
        # A question that needs root keeps its place while sudo runs.
        question = subprocess.Popen(["docker", "exec", "-u", "dev", "-e", "HOME=/home/dev", PC, "/opt/mirilla/mirilla",
                                     "box", "container-logs", "nap"], stdout=subprocess.DEVNULL)
        self.addCleanup(question.wait)
        for _ in range(60):
            if root(SERVER, "pgrep -x sleep", check=False).returncode == 0:
                break
            time.sleep(0.1)
        self.assertEqual(free(), 3)
        question.wait()
        hold(5)
        started = time.monotonic()
        self.ok("help")
        self.assertGreater(time.monotonic() - started, 2)
        hold(40)
        self.shim(SERVER, "sleep", "exit 0")
        done = agent("box", "help")
        self.assertEqual((done.returncode, done.stdout, done.stderr), (2, "", "mirilla-gate: busy; try again\n"))
        root(SERVER, "pkill -f '^/bin/sleep 40'")
        until(4)
        root(SERVER, f"for n in 1 2 3 4; do mv {SLOTS}$n {SLOTS}$n.away; done")
        self.addCleanup(root, SERVER, f"for n in 1 2 3 4; do mv {SLOTS}$n.away {SLOTS}$n; done")
        self.ok("help")

    def test_no_question_without_its_log_or_its_limit(self):
        before = root(SERVER, "stat -c %y /usr/local/sbin/mirilla-gate").stdout
        for tool in ("logger", "flock"):
            with self.subTest(tool):
                root(SERVER, f"mv /usr/bin/{tool} /usr/bin/{tool}.away")
                try:
                    asked, added = agent("box", "status"), self.add()
                finally:
                    root(SERVER, f"mv /usr/bin/{tool}.away /usr/bin/{tool}")
                self.assertEqual((asked.returncode, asked.stdout, asked.stderr),
                                 (2, "", f"mirilla-gate: {tool} is not on this server\n"))
                self.assertEqual(added.returncode, 1, added.stdout)
                self.assertIn(f"mirilla: the server needs {tool}, from the package util-linux", added.stderr)
        self.assertEqual(root(SERVER, "stat -c %y /usr/local/sbin/mirilla-gate").stdout, before)
        self.shim(SERVER, "logger", "echo 'socket /dev/log: no such file' >&2; exit 1")
        done = agent("box", "check")
        self.assertEqual((done.returncode, done.stdout, done.stderr),
                         (0, "ok\n", "mirilla-gate: this question could not be logged on the server\n"))

    def test_sudo_rule_and_check(self):
        self.assertEqual(root(SERVER, "cat /etc/sudoers.d/mirilla").stdout, RULE)
        self.assertEqual(self.ok("check"), "ok\n")
        root(SERVER, "cp -p /etc/sudoers /root/sudoers.keep; sed -i '1i Defaults:mirilla requiretty' /etc/sudoers")
        self.addCleanup(self.readd)
        self.addCleanup(root, SERVER, "cp -p /root/sudoers.keep /etc/sudoers")
        self.readd()
        self.assertEqual(root(SERVER, "cat /etc/sudoers.d/mirilla").stdout,
                         RULE + "Defaults:mirilla !requiretty\n")
        self.assertEqual(self.ok("check"), "ok\n")

    def test_add_says_when_sudo_ignores_the_rule(self):
        root(SERVER, "cp -p /etc/sudoers /root/sudoers.full; mv /etc/sudoers.d /root/sudoers.d; "
                     "sed -i '/includedir/d' /etc/sudoers; echo 'admin ALL=(ALL) NOPASSWD: ALL' >> /etc/sudoers")
        self.addCleanup(self.readd)
        self.addCleanup(root, SERVER, "cp -p /root/sudoers.full /etc/sudoers; mv /etc/sudoers.d /root/sudoers.d.made; "
                                      "mv /root/sudoers.d /etc/sudoers.d")
        done = self.add()
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("installed, but sudo ignores its rule; look for a missing includedir line in /etc/sudoers",
                      done.stderr)
        self.assertEqual(root(SERVER, "stat -c %a /etc/sudoers.d").stdout, "750\n")

    def test_failed_add_leaves_no_temporary_files(self):
        self.addCleanup(self.readd)
        self.shim(SERVER, "visudo", "exit 1")
        done = self.add()
        self.assertEqual(done.returncode, 1, done.stdout)
        left = root(SERVER, "find /tmp -name 'tmp.*'; find /usr/local/sbin /var/lib/mirilla -name '*.new'")
        self.assertEqual(left.stdout, "")

    def test_refuses_a_name_registered_for_another_server(self):
        address = root(SERVER, "hostname -i").stdout.split()[0]
        before = root(SERVER, f"stat -c %y {KEYS}").stdout
        for command in ("add", "remove"):
            for words, other in (([f"admin@{address}"], f"{address}:22"), (["admin@server", "-p", "2222"], "server:2222")):
                with self.subTest((command, other)):
                    done = agent(command, "box", *words, "-i", "/home/dev/admin")
                    self.assertEqual((done.returncode, done.stdout, done.stderr),
                                     (1, "", f"mirilla: box is server:22, not {other}; use another name, or take it "
                                  "out of /home/dev/.config/mirilla/servers.json if it moved\n"))
        self.assertEqual(root(SERVER, f"stat -c %y {KEYS}").stdout, before)
        self.assertEqual(agent("list").stdout, "box\tserver:22\n")

    def test_several_computers_share_a_server(self):
        ours = " ".join(dev("cat", "/etc/mirilla/ca.pub").stdout.split()[:2])
        name = root(PC, "cat /proc/sys/kernel/hostname").stdout.strip()
        self.addCleanup(self.readd)
        rename = "python3 -c 'import socket, sys; socket.sethostname(sys.argv[1])' "
        self.addCleanup(root, PC, rename + name)
        root(PC, rename + "test_pc")
        self.readd()  # renamed: the same key, so still one line
        line = root(SERVER, f"cat {KEYS}").stdout
        self.assertRegex(line, r"^cert-authority,.* mirilla-ca@test-pc\n$")
        start = line.split(" ssh-ed25519 ")[0]
        dev("sh", "-c", "rm -f /tmp/other*; ssh-keygen -q -t ed25519 -N '' -f /tmp/other")
        other = f"{start} {' '.join(dev('cat', '/tmp/other.pub').stdout.split()[:2])} mirilla-ca@other\n"
        # Another computer's line, and ours as the previous version wrote it.
        root(SERVER, f"cat >> {KEYS}", input=other + f"{start} {ours} mirilla-ca\n")
        self.readd()
        self.assertEqual(sorted(root(SERVER, f"cat {KEYS}").stdout.splitlines()), sorted([line.strip(), other.strip()]))
        self.ok("help")

    def test_lost_chip_makes_a_new_authority(self):
        def setup():
            done = root(PC, SETUP, check=False)
            self.assertEqual(done.returncode, 0, done.stderr)
            return done.stderr, root(PC, "cat /etc/mirilla/ca.pub").stdout

        said, before = setup()
        self.assertNotIn("mirilla add", said)
        root(PC, "echo junk > /etc/mirilla/ca.cred")
        self.addCleanup(self.readd)
        said, after = setup()
        self.assertIn("run mirilla add again for every server", said)
        self.assertNotEqual(after, before)
        self.assertEqual(root(PC, "cat /etc/mirilla/ca.cred.old").stdout, "junk\n")
        self.assertEqual(setup()[1], after)

    def test_setup_warns_about_the_docker_group(self):
        self.assertNotIn("docker group", root(PC, SETUP).stderr)
        root(PC, "groupadd -f docker; usermod -aG docker dev")
        self.addCleanup(root, PC, "gpasswd -d dev docker")
        self.assertIn("dev is in the docker group", root(PC, SETUP).stderr)

    def test_signing_makes_no_copy_of_the_key(self):
        public = dev("cat", "/home/dev/admin.pub").stdout.split()[1]
        # A stand-in ssh-keygen notes which key it is given and which files in the runtime folder hold a key.
        out = root(PC, f"""d=$(mktemp -d -p /root); mkdir $d/bin $d/run $d/cred; export d
            ssh-keygen -q -t ed25519 -N '' -f $d/cred/ca; chmod 400 $d/cred/ca
            cat > $d/bin/ssh-keygen <<'EOF'
#!/bin/sh
echo "signs with: $3"; echo "copies: $(grep -rl PRIVATE $d/run)"
exec /usr/bin/ssh-keygen "$@"
EOF
            chmod 755 $d/bin/ssh-keygen; echo "key: $d/cred/ca"
            echo "ssh-ed25519 {public} test" | PATH=$d/bin:$PATH RUNTIME_DIRECTORY=$d/run CREDENTIALS_DIRECTORY=$d/cred \
                sh /opt/mirilla/local/ca-sign 2>&1""").stdout
        key = re.search(r"key: (\S+)", out).group(1)
        self.assertIn(f"signs with: {key}\ncopies: \n", out)

    def test_local_log_and_messages(self):
        ask = ("import socket;s=socket.socket(socket.AF_UNIX);s.connect('/run/mirilla-ca.sock');"
               "s.sendall(b'x y z\\n');s.recv(9)")
        root(PC, "logger -t mirilla-ca FORGED")
        self.ok("help")
        dev("python3", "-c", ask)
        time.sleep(1)
        log = root(PC, "/opt/mirilla/mirilla log").stdout
        self.assertIn("refused: key type", log)
        self.assertRegex(log, r"signed box\.help serial \d+")
        self.assertNotIn("FORGED", log)
        for mode, text, setup, waits in (("missing", "does not answer", True, False),
                                         ("refused", "does not answer", True, False),
                                         ("twice", "signed", False, False), ("always", "mirilla log", False, True)):
            with self.subTest(mode):
                said, seconds = dev("python3", "-c", AUTHORITY, mode).stdout.splitlines()
                self.assertIn(text, said)
                self.assertEqual("mirilla setup" in said, setup, said)
                self.assertEqual(3 < float(seconds) < 8, waits, seconds)

    def test_refuses_everything_else(self):
        for words in (["id"], ["sh"], ["run", "status"], ["logs", "ssh", "--lines", "9999"], ["logs", "-f"],
                      ["service", "--help"], ["container", "web", "--format"], ["status", "extra"],
                      ["container-logs", "web", "--follow", "1"], ["internal-sftp"], ["cert", "-x"]):
            with self.subTest(words):
                done = raw("", "mirilla", *words)
                self.assertEqual((done.returncode, done.stdout), (2, ""), done.stderr)
        for request in ("status; id", "status\nid", "status $(id)", "status | id", "status > /tmp/x", "logs /etc/shadow",
                        "logs *", "status `id`"):
            with self.subTest(request):
                done = raw("", "mirilla", request)
                self.assertEqual((done.returncode, done.stdout), (2, ""), done.stderr)

    def test_no_terminal_no_tunnels_no_other_user(self):
        self.assertNotIn("$", raw("-tt", "mirilla").stdout)
        tunnel = raw("-oExitOnForwardFailure=yes -R 9999:localhost:22", "mirilla", "help")
        self.assertNotEqual(tunnel.returncode, 0)
        self.assertNotEqual(raw("-W localhost:22", "mirilla").returncode, 0)
        for user in ("admin", "root"):
            done = raw("-oIdentitiesOnly=yes", user, "id")
            self.assertEqual((done.returncode, done.stdout), (255, ""))

    def test_account_owns_nothing_and_is_in_no_group(self):
        self.assertEqual(root(SERVER, "id -nG mirilla").stdout, "mirilla\n")
        self.assertEqual(root(SERVER, "find / -xdev -user mirilla -not -path '/proc/*'").stdout, "")
        for path in ("/usr/local/sbin/mirilla-gate", "/var/lib/mirilla/.ssh/authorized_keys"):
            self.assertNotEqual(root(SERVER, f"runuser -u mirilla -- test -w {path}", check=False).returncode, 0)
        self.assertEqual(root(SERVER, "getent shadow mirilla | cut -d: -f2").stdout, "*\n")
        self.assertNotEqual(root(SERVER, "runuser -u mirilla -- sudo -n id", check=False).returncode, 0)

    def test_certificates_are_short_and_only_for_the_audit_account(self):
        text = raw("show", "").stdout
        self.assertRegex(text, r"Principals: \n\s+mirilla\n")
        self.assertRegex(text, r"Extensions: \(none\)")
        start, end = text.split("Valid: from ")[1].split("\n")[0].split(" to ")
        seconds = time.mktime(time.strptime(end, "%Y-%m-%dT%H:%M:%S")) - time.mktime(time.strptime(start, "%Y-%m-%dT%H:%M:%S"))
        self.assertLessEqual(seconds, 420)
        # The user of the computer cannot read the authority's key.
        self.assertNotEqual(dev("cat", "/etc/mirilla/ca.cred").returncode, 0)
        self.assertNotIn("PRIVATE", root(PC, "cat /etc/mirilla/ca.cred").stdout)

    def test_authority_refuses_other_requests(self):
        ask = ("import socket,sys;s=socket.socket(socket.AF_UNIX);s.connect('/run/mirilla-ca.sock');"
               "s.sendall(sys.argv[1].encode()+b'\\n');print(s.recv(9999).decode(),end='')")
        key = dev("cat", "/home/dev/admin.pub").stdout.split()[1]
        for request in ("ssh-rsa AAAA x", f"ssh-ed25519 {key} x -n root", f"ssh-ed25519 {key} -x", "ssh-ed25519 x y", ""):
            with self.subTest(request):
                self.assertEqual(dev("python3", "-c", ask, request).stdout, "")

    def test_every_use_is_logged_on_both_sides(self):
        self.ok("service", "cron")
        raw("", "mirilla", "status; id")
        self.assertRegex(root(SERVER, "journalctl -t mirilla-gate").stdout, r"request from [\d.]+: service cron")
        self.assertIn("refused a request", root(SERVER, "journalctl -t mirilla-gate").stdout)
        self.assertRegex(root(PC, "journalctl -t mirilla-ca").stdout, r"signed box\.service serial \d+")
        self.assertIn("mirilla:box.service", root(SERVER, "journalctl -t sshd -t sshd-session -t sshd-auth").stdout)

    def test_stops_when_the_server_is_another_one(self):
        path = "/home/dev/.config/mirilla/known_hosts"
        good = dev("cat", path).stdout
        self.assertGreaterEqual(len(good.splitlines()), 2)
        try:
            dev("sh", "-c", f"rm -f /tmp/k*; ssh-keygen -q -t ed25519 -N '' -f /tmp/k; echo box $(cut -d' ' -f1,2 /tmp/k.pub) > {path}")
            done = agent("box", "status")
            self.assertEqual((done.returncode, done.stdout), (255, ""))
        finally:
            docker("exec", "-i", "-u", "dev", PC, "sh", "-c", f"cat > {path}", input=good)
        self.ok("help")

    def test_clear_errors(self):
        for words, text in ((["nope", "status"], "unknown server: nope"), (["box", "status; id"], "only plain words"),
                            (["add", "list", "admin@server"], "the name uses")):
            with self.subTest(words):
                done = agent(*words)
                self.assertEqual((done.returncode, done.stdout), (1, ""))
                self.assertIn(text, done.stderr)

    def test_setup_installs_a_root_owned_copy(self):
        def installed():
            out = root(PC, f"find {LIB} -printf '%U:%G %m %P\\n'; sha256sum $(find {LIB} -type f | sort); "
                           "ls -d /usr/local/lib/mirilla*").stdout
            self.assertEqual(sorted(line for line in out.splitlines() if line.startswith("0:0 ")),
                             sorted(f"0:0 {mode} {path}" for path, mode in COPY.items()))
            self.assertEqual(out.splitlines()[-1], LIB)
            self.assertEqual(out.count("/usr/local/lib/mirilla."), 0)
            return out

        before = installed()
        self.assertEqual(root(PC, "readlink /usr/local/bin/mirilla").stdout, LIB + "/mirilla\n")
        self.assertIn(f"ExecStart={LIB}/local/ca-sign\n", root(PC, "cat /etc/systemd/system/mirilla-ca@.service").stdout)
        self.assertEqual(dev("mirilla", "list").stdout, agent("list").stdout)
        # Setup from the installed copy itself.
        done = root(PC, f"SUDO_USER=dev MIRILLA_SEAL=host sh {LIB}/local/setup.sh", check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(installed(), before)
        self.ok("help")
        # A setup that fails keeps the previous copy.
        done = root(PC, "d=$(mktemp -d); cp -r /opt/mirilla/. $d; echo '# changed' >> $d/server/mirilla-gate; "
                        "mv $d/server/uninstall.sh $d/away; SUDO_USER=dev MIRILLA_SEAL=host sh $d/local/setup.sh",
                    check=False)
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertEqual(installed(), before)
        # A file of that name that is not ours is not replaced.
        self.addCleanup(root, PC, "rm -f /usr/local/bin/mirilla; " + SETUP)
        root(PC, "rm -f /usr/local/bin/mirilla; echo theirs > /usr/local/bin/mirilla")
        done = root(PC, SETUP, check=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("/usr/local/bin/mirilla is not ours", done.stderr)
        self.assertEqual(root(PC, "cat /usr/local/bin/mirilla").stdout, "theirs\n")

    def test_the_installed_copy_ignores_the_users_python_settings(self):
        dev("sh", "-c", "mkdir -p /tmp/evil; echo 'print(\"evil\")' > /tmp/evil/json.py")
        for tool in ("mirilla", "/opt/mirilla/mirilla"):
            done = dev("env", "PYTHONPATH=/tmp/evil", tool, "list")
            self.assertEqual((done.returncode, done.stdout), (0, agent("list").stdout), done.stderr)

    def test_add_and_remove_run_the_installed_copy(self):
        differs = "mirilla: this copy differs from the installed one, which runs; run mirilla setup to update it\n"
        dev("sh", "-c", "rm -rf /home/dev/edited; cp -r /opt/mirilla /home/dev/edited; "
                        "sed -i '1a touch /root/poisoned' /home/dev/edited/server/install.sh /home/dev/edited/server/uninstall.sh")
        self.addCleanup(self.readd)
        self.addCleanup(root, SERVER, "rm -f /root/poisoned")
        done = self.add(tool="/home/dev/edited/mirilla")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(differs, done.stderr)
        removed = dev("/home/dev/edited/mirilla", "remove", "box", "admin@server", "-i", "/home/dev/admin")
        self.assertEqual(removed.returncode, 0, removed.stderr)
        self.assertIn(differs, removed.stderr)
        self.assertNotEqual(root(SERVER, "test -e /root/poisoned", check=False).returncode, 0)
        for tool in ("mirilla", "/opt/mirilla/mirilla"):
            done = self.add(tool=tool)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertNotIn("differs", done.stderr)

    def test_show_changes_nothing(self):
        def state():
            return (root(SERVER, "stat -c '%n %y %z' /etc/passwd /etc/group /var/lib/mirilla /var/lib/mirilla/* "
                                 "/usr/local/sbin/mirilla-gate /etc/sudoers.d /etc/sudoers.d/*").stdout,
                    agent("list").stdout, dev("sh", "-c", "cat ~/.config/mirilla/*").stdout)

        before = state()
        # Any connection would be noted, and the one that sends the script is kept.
        self.shim(PC, "ssh", 'case "$*" in *base64*) printf %s "$*" > /tmp/sent; exit 1;; esac\n'
                             'case "$*" in *-G*) ;; *) echo "$*" >> /tmp/connected;; esac\nexec /usr/bin/ssh "$@"')
        root(PC, "rm -f /tmp/sent /tmp/connected")
        authority = " ".join(dev("cat", "/etc/mirilla/ca.pub").stdout.split()[:2])
        shown = {}
        for mode, words in (("basic", []), ("full", ["--full"])):
            done = agent("add", "fresh", "admin@nowhere.invalid", "-i", "/home/dev/my key", "-p", "2222", "--show", *words)
            self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
            text, shown[mode] = done.stdout.split("The script that would run as root:\n\n")
            for part in ("account mirilla", "/var/lib/mirilla", "/usr/local/sbin/mirilla-gate", "access line",
                         "opens no ports, leaves nothing running",
                         "mirilla remove fresh admin@nowhere.invalid -i '/home/dev/my key' -p 2222"):
                self.assertIn(part, text)
            self.assertEqual("no sudo rule" in text, mode == "basic", text)
            self.assertEqual("systemd-journal, if" in text, mode == "basic", text)
            self.assertEqual("sudo rule /etc/sudoers.d/mirilla" in text, mode == "full", text)
            self.assertIn(f"mode={mode}\n", shown[mode])
            self.assertIn(authority, shown[mode])
        self.assertEqual(root(PC, "cat /tmp/connected /tmp/sent", check=False).stdout, "")
        # It is the very script that add sends.
        for mode, words in (("basic", []), ("full", ["--full"])):
            done = agent("add", "box", "admin@server", "-i", "/home/dev/admin", *words)
            self.assertEqual(done.returncode, 1, done.stdout)
            packed = re.search(r"echo (\S+) \| base64 -d", root(PC, "cat /tmp/sent").stdout).group(1)
            self.assertEqual(base64.b64decode(packed).decode(), shown[mode])
        self.assertEqual(state(), before)
        # Before the computer is set up.
        root(PC, "mv /etc/mirilla/ca.pub /etc/mirilla/ca.pub.away")
        self.addCleanup(root, PC, "mv /etc/mirilla/ca.pub.away /etc/mirilla/ca.pub")
        done = agent("add", "fresh", "admin@server", "--show")
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        self.assertIn("(made by mirilla setup)", done.stdout)
        self.assertEqual(agent("add", "fresh", "admin@server").stderr, "mirilla: run mirilla setup first\n")

    def test_basic_mode_is_the_default_and_runs_nothing_as_root(self):
        self.addCleanup(self.readd)
        done = self.add_basic()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("box is ready (basic mode: nothing runs as root", done.stdout)
        left = root(SERVER, "ls /etc/sudoers.d/mirilla /var/lib/mirilla/full", check=False)
        self.assertEqual(left.stdout, "")
        self.assertEqual(sorted(root(SERVER, "id -nG mirilla").stdout.split()), ["mirilla", "systemd-journal"])
        self.shim(SERVER, "sudo", "touch /tmp/sudo-ran; exit 1")
        root(SERVER, "rm -f /tmp/sudo-ran; groupadd -f docker; usermod -aG docker mirilla")
        self.addCleanup(root, SERVER, "gpasswd -d mirilla docker", check=False)
        for words in FULL_ONLY:
            with self.subTest(words):
                done = agent("box", *words)
                self.assertEqual((done.returncode, done.stdout, done.stderr), (
                    2, "", "mirilla-gate: this server answers only what needs no administrator rights; the owner can "
                    f"allow {words[0]} with: mirilla add --full\n"))
        self.assertIn("Accepted publickey", self.ok("logs", "ssh", "--since", "1h"))
        self.assertIn("Accepted publickey for admin", self.ok("logins"))
        ports = self.ok("ports")
        self.assertTrue(ports.startswith("program names of other accounts need full mode\n"), ports)
        self.assertIn(":22", ports)
        self.assertEqual(self.ok("check"), "ok\n")
        self.ok("status")
        text = self.ok("help")
        self.assertEqual(text.splitlines()[-1],
                         "mode: basic (nothing runs as root; the owner allows [full] with: mirilla add --full)")
        for words in FULL_ONLY:
            self.assertRegex(text, rf"(?m)^{words[0]}\b.*\[full\]")
        self.assertNotRegex(text, r"(?m)^(status|logs|ports|logins)\b.*\[full\]")
        self.assertNotEqual(root(SERVER, "test -e /tmp/sudo-ran", check=False).returncode, 0)
        root(SERVER, "rm -f /usr/local/sbin/sudo")
        # Back to full mode: the mode is what the last add said.
        done = self.add()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("box is ready (full mode", done.stdout)
        self.assertEqual(root(SERVER, "stat -c '%U:%G %a' /var/lib/mirilla/full").stdout, "root:root 644\n")
        self.assertEqual(root(SERVER, "cat /etc/sudoers.d/mirilla").stdout, RULE)
        self.assertEqual(sorted(root(SERVER, "id -nG mirilla").stdout.split()), ["docker", "mirilla"])
        self.assertEqual(self.ok("help").splitlines()[-1], "mode: full ([full] questions run as root)")

    def test_only_full_mode_needs_sudo(self):
        self.addCleanup(self.readd)
        root(SERVER, "mkdir -p -m 700 /root/.ssh; cat > /root/.ssh/authorized_keys",
             input=dev("cat", "/home/dev/admin.pub").stdout)
        self.addCleanup(root, SERVER, "rm -f /root/.ssh/authorized_keys")
        root(SERVER, 'for t in sudo visudo; do p=$(command -v $t); mv "$p" "$p.away"; echo "$p" >> /root/moved; done')
        self.addCleanup(root, SERVER, 'while read p; do mv "$p.away" "$p"; done < /root/moved; rm /root/moved')
        done = self.add_basic("root@server")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.ok("status")
        done = self.add(target="root@server")
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("mirilla: the server needs sudo installed", done.stderr)

    def test_busybox_installs_and_removes_in_basic_mode(self):
        tool = runpy.run_path(os.path.join(TOOL, "mirilla"))
        install = tool["install_script"](False, "ssh-ed25519 AAAA", "mirilla-ca@test")
        steps = ("addgroup -S systemd-journal; cat > /tmp/install && sh /tmp/install >&2 && id -nG mirilla && "
                 "ls /var/lib/mirilla && sh /s/uninstall.sh >&2 && ! id mirilla 2>/dev/null && ! ls -d /var/lib/mirilla")
        done = docker("run", "--rm", "-i", "-v", os.path.join(TOOL, "server") + ":/s:ro", "alpine", "sh", "-c", steps,
                      input=install, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(sorted(done.stdout.split()),
                         sorted(["mirilla", "systemd-journal", "slot1", "slot2", "slot3", "slot4"]))
        self.assertIn("mirilla: removed; checked that nothing is left", done.stderr)

    def test_zz_remove_takes_everything_out(self):
        def remove():
            return agent("remove", "box", "admin@server", "-i", "/home/dev/admin")

        # Something left is said, and the server stays in the list.
        root(SERVER, "touch /var/lib/mirilla/stranger")
        done = remove()
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("mirilla: still there: /var/lib/mirilla", done.stderr)
        self.assertIn("something is left on the server", done.stderr)
        self.assertNotIn("nothing is left", done.stdout + done.stderr)
        self.assertEqual(agent("list").stdout, "box\tserver:22\n")
        root(SERVER, "rm /var/lib/mirilla/stranger")
        done = remove()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("mirilla: removed; checked that nothing is left", done.stdout)
        self.assertIn("the server's own log keeps the record", done.stdout)
        self.assertEqual(agent("list").stdout, "")
        self.assertEqual(raw("", "mirilla", "help").returncode, 255)
        # Also for a name that is not registered: an add may have failed halfway.
        unregistered = remove()
        self.assertEqual(unregistered.returncode, 0, unregistered.stderr)
        left = root(SERVER, "ls -d /var/lib/mirilla /usr/local/sbin/mirilla-gate /etc/sudoers.d/mirilla; id mirilla; "
                            "getent group mirilla", check=False)
        self.assertEqual(left.stdout, "")
        again = self.add()
        self.assertEqual(again.returncode, 0, again.stderr)

    def test_zzz_setup_remove_takes_everything_off_this_computer(self):
        def setup(*words, tool="/opt/mirilla/mirilla"):
            return dev("env", "MIRILLA_SEAL=host", tool, "setup", *words)

        def left():
            return root(PC, f"ls -d /etc/mirilla {LIB}* /usr/local/bin/mirilla /etc/systemd/system/mirilla-ca* "
                            "/etc/systemd/system/*.wants/mirilla-ca* /run/mirilla-ca.sock /dev/shm/mirilla*; "
                            "systemctl list-units --all --no-legend 'mirilla-ca*'", check=False).stdout

        root(PC, "cat > /etc/sudoers.d/dev-test; chmod 440 /etc/sudoers.d/dev-test",
             input="dev ALL=(ALL) NOPASSWD: ALL\nDefaults env_keep += MIRILLA_SEAL\n")
        self.addCleanup(root, PC, "rm -f /etc/sudoers.d/dev-test; " + SETUP)
        config = dev("sh", "-c", "cat ~/.config/mirilla/*").stdout
        root(PC, "mount -t tmpfs none /etc/mirilla")  # cannot be deleted
        done = setup("--remove", tool="mirilla")
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("mirilla: still there: /etc/mirilla", done.stderr)
        self.assertNotIn("nothing is left", done.stdout + done.stderr)
        root(PC, "umount /etc/mirilla")
        done = setup("--remove")
        self.assertEqual(done.returncode, 0, done.stderr)
        for text in ("nothing is left", "key of its authority is destroyed", "keep their access until mirilla remove"):
            self.assertIn(text, done.stdout)
        self.assertEqual(left(), "")
        self.assertEqual(dev("sh", "-c", "cat ~/.config/mirilla/*").stdout, config)
        done = setup()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("this computer is ready", done.stdout)
        self.assertIn(LIB, left())


if __name__ == "__main__":
    unittest.main()
