"""End to end, in two throwaway containers: a computer with the certificate authority and a server.

python3 -m unittest discover -s tests   (needs Docker 28 or newer)
MIRILLA_TEST_SYSTEM=debian:13 uses another system for the server; it is ubuntu:24.04 otherwise.
"""

import base64
import json
import os
import re
import runpy
import signal
import subprocess
import sys
import tempfile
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
        "server/mirilla-gate": 755, "server/uninstall.sh": 644, "server/admin-install.sh": 644, "local/admin-run": 755,
        "local/register.sh": 644, "local/mirilla-admin.socket": 644, "local/mirilla-admin@.service": 644,
        "local/mirilla-admin-stop.socket": 644, "local/mirilla-admin-stop@.service": 644,
        "local/io.github.jaed69.mirilla.policy": 644, "local/notify.py": 644, "watch": 644,
        "local/saved.py": 644, "server/files.sh": 644}
RULE = "mirilla ALL=(root) NOPASSWD: /usr/local/sbin/mirilla-gate\n"
FULL_ONLY = (["containers"], ["container", "web"], ["container-logs", "web"], ["usage"], ["firewall"], ["ssh-config"],
             ["deleted-files"])
# Healthy figures for /proc/meminfo and /proc/loadavg, which otherwise are those of the computer running the tests.
MEMINFO, LOADAVG = "MemTotal: 1000000 kB\nMemAvailable: 500000 kB\n", "0.10 0.10 0.10 1/100 100\n"
# Cron lines that carry a secret in every place one can be written.
CRON = r"""# a comment with hunter2
MAILTO=hunter2@example.com
PASSWORD = hunter2
*/5 * * * * root /usr/local/bin/backup.sh --password hunter2
0 3 * * Mon-Fri root PGPASSWORD=hunter2 /usr/bin/pg_dump -U hunter2 shop>>/tmp/hunter2
15 2 * * * root A="x hunter2" B='y hunter2' C=a\ hunter2 run-it hunter2
@reboot admin /opt/app/start.sh%hunter2
30 1 1 jan sun root mysql%hunter2
1 0 * * * root TOKEN=$(cat hunter2) /bin/x
2 0 * * * root X="$(echo " hunter2 ")" /bin/x
3 0 * * * root X=${Y:-a hunter2 b} /bin/x
4 0 * * * root X="unterminated hunter2
5 0 * * * root X=a;mysql hunter2
6 0 * * * root X=$'a\' hunter2 ' /bin/x
7 0 * * * root X=`echo hunter2` /bin/x
8 0 * * * root "/opt/hunter2 dir/run" x
9 0 * * * root --password=hunter2
0 0 * * * nosuchuser hunter2
0 0 * * * mysqldump hunter2
1 2 3 hunter2
0 0 * * hunter2 root x
hunter2 * * * * root x
"""
JOBS = ["*/5 * * * * root backup.sh", "0 3 * * Mon-Fri root pg_dump", "15 2 * * * root run-it",
        "@reboot admin start.sh", "30 1 1 jan sun root mysql"] + [f"{n} 0 * * * root ?" for n in range(1, 10)] + [
        "a line not understood"] * 5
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
# Twenty stand-in servers, the first the slowest: how many are asked at once, and in which order they print.
MANY = r"""
import runpy, subprocess, threading, time
tool = runpy.run_path("/opt/mirilla/mirilla")
names, lock, busy = [f"s{n}" for n in range(20)], threading.Lock(), [0, 0]
def ask(name, words, **options):
    with lock:
        busy[0] += 1
        busy[1] = max(busy)
    time.sleep(1 if name == "s0" else 0.2)
    with lock:
        busy[0] -= 1
    return subprocess.CompletedProcess([], 0, name + "\n", "")
tool["main"].__globals__["ask"] = ask
tool["main"].__globals__["servers"] = lambda: {name: {"host": "x", "port": 22} for name in names}
code = tool["main"]([",".join(names), "check"])
print(busy[1], code)
"""
SHOWN = ("GET /health 200", '"user": "ana"', '"status":500', '"path":"/pay"', "page=3",
         "task-runner-production-one finished", "PWD=/home/x", "after the key block", "after a forged header",
         '{"password":[hidden],"path":"/pay"}', "accents: año, café, 10 € 🙂 ¿qué? ¢°\ttab", " and 2J and  done")
# What a terminal obeys: every control character but tab and newline, DEL, and the C1 codes.
CONTROLS = r"[\x00-\x08\x0b-\x1f\x7f-\x9f]"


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
        if docker("image", "inspect", "alpine", check=False).returncode:
            docker("pull", "-q", "alpine")  # or the first docker run announces the download on stderr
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
        self.assertEqual([line for line in out.split("\n") if re.search("hunter2|kiwi|mango", line)], [])
        self.assertEqual(re.findall(CONTROLS, out), [])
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
        for question in ("schedule", "deleted-files", "mounts", "pressure"):
            self.ok(question)

    def put(self, box, path, text):
        """A file of the box that is gone when the test ends."""
        root(box, f"mkdir -p $(dirname {path}); cat > {path}", input=text)
        self.addCleanup(root, box, f"rm -f {path}")

    def over(self, path, text):
        """Show the server another content for a file, until the test ends."""
        fake = root(SERVER, "mktemp -p /root fake.XXXXXX").stdout.strip()
        root(SERVER, f"cat > {fake}; chmod 644 {fake}; mount --bind {fake} {path}", input=text)
        self.addCleanup(root, SERVER, f"umount {path}; rm {fake}")

    def fstab(self, text):
        root(SERVER, "cp -p /etc/fstab /root/fstab.keep 2>/dev/null || true; cat > /etc/fstab", input=text)
        self.addCleanup(root, SERVER, "[ ! -e /root/fstab.keep ] || mv /root/fstab.keep /etc/fstab")

    def mounted(self, point, options="rw"):
        root(SERVER, f"mkdir -p {point}; mount -t tmpfs -o {options} none {point}")
        self.addCleanup(root, SERVER, f"umount {point}; rmdir {point}")

    def healthy(self):
        """A server with nothing to report, whatever the computer running the tests is doing."""
        self.over("/proc/meminfo", MEMINFO)
        self.over("/proc/loadavg", LOADAVG)
        self.fstab("# nothing\n")
        self.shim(SERVER, "timedatectl", "echo yes")
        self.shim(SERVER, "df", "echo Filesystem")
        root(SERVER, "systemctl reset-failed; rm -f /var/run/reboot-required")

    def attention(self):
        done = agent("box", "status")
        first, rest = done.stdout.split("\n\n", 1)
        self.assertEqual(first.splitlines()[0], "## needs attention", done.stderr)
        self.assertIn("## memory", rest)
        return first.splitlines()[1:]

    def test_status_says_first_what_is_wrong(self):
        self.healthy()
        self.assertEqual(self.attention(), ["nothing found"])
        self.over("/proc/meminfo", "MemTotal: 1000000 kB\nMemAvailable: 50000 kB\n")
        self.over("/proc/loadavg", "0.10 0.10 9999.00 1/100 100\n")
        self.mounted("/mnt/ro", "ro")
        self.mounted("/mnt/asked-ro", "ro")
        self.fstab("/dev/x /mnt/missing ext4 defaults 0 0\n/dev/y /mnt/ro ext4 defaults 0 0\n"
                   "/dev/z /mnt/asked-ro ext4 ro 0 0\n/dev/w /mnt/later ext4 noauto 0 0\n")
        self.shim(SERVER, "timedatectl", "echo no")
        self.shim(SERVER, "df", r"""echo Filesystem
case $1 in
    -PTi) printf '/dev/a ext4 100 95 5 95%% /srv\n/dev/b tmpfs 9 9 0 100%% /run\n/dev/c vfat 0 0 0 - /boot/efi\n' ;;
    -PT) printf '%s\n' '/dev/a ext4 100 90 10 90% /' '/dev/d ext4 100 89 11 89% /fine' '/dev/e squashfs 1 1 0 100% /snap/x' \
        'overlay overlay 1 1 0 100% /layer' 'efivarfs efivarfs 1 1 0 99% /sys/firmware/efi/efivars' \
        '/dev/f tmpfs 1 1 0 100% /run' '/dev/h xfs 100 99 1 99% /mnt/my disk' ;;
esac""")
        root(SERVER, "touch /var/run/reboot-required")
        self.addCleanup(root, SERVER, "rm /var/run/reboot-required; systemctl reset-failed")
        root(SERVER, "systemd-run --unit=broken /bin/false", check=False)
        time.sleep(1)
        cpus = root(SERVER, "nproc").stdout.strip()
        self.assertEqual(self.attention(), [
            "failed service: broken.service", "disk /: 90% of its space used", "disk /mnt/my disk: 99% of its space used",
            "disk /srv: 95% of its inodes used", "low memory: 5% available",
            f"high load: 9999.00 over the last 15 minutes, with {cpus} processors", "reboot pending",
            "not mounted: /mnt/missing (it is in fstab)", "read-only: /mnt/ro (fstab wants it writable)",
            "clock not synchronised"])

    def test_status_names_the_checks_it_cannot_run(self):
        self.healthy()
        for tool in ("systemctl", "df", "timedatectl"):
            self.shim(SERVER, tool, "exit 1")
        self.over("/proc/meminfo", "MemTotal: 1000000 kB\n")
        self.assertEqual(self.attention(), [
            "nothing found", "not checked: failed services", "not checked: disk space", "not checked: disk inodes",
            "not checked: memory", "not checked: clock"])
        # A server without timedatectl has no clock to ask about.
        root(SERVER, "rm /usr/local/sbin/timedatectl; mv /usr/bin/timedatectl /usr/bin/timedatectl.away")
        self.addCleanup(root, SERVER, "mv /usr/bin/timedatectl.away /usr/bin/timedatectl")
        self.assertNotIn("not checked: clock", self.attention())

    def test_schedule_shows_programs_and_never_their_arguments(self):
        self.put(SERVER, "/etc/crontab", "SHELL=/bin/sh\n17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n")
        self.put(SERVER, "/etc/cron.d/mirilla-test", CRON)
        self.put(SERVER, "/etc/cron.d/closed", "0 1 * * * root /bin/true hunter2\n")
        root(SERVER, "chmod 600 /etc/cron.d/closed")
        self.put(SERVER, "/etc/cron.weekly/rotate-it", "#!/bin/sh\n# hunter2\n")
        self.put(SERVER, "/var/spool/cron/crontabs/admin",
                 "# hunter2\nAPI_KEY=hunter2\n* * * * * /home/admin/sync.sh hunter2\n@daily curl -H hunter2 x\n")
        for unit, text in (("nightly.service", "[Service]\nExecStart=/bin/true\n"),
                           ("nightly.timer", "[Unit]\nDescription=run --password hunter2\n[Timer]\nOnCalendar=daily\n")):
            self.put(SERVER, "/etc/systemd/system/" + unit, text)
        self.addCleanup(root, SERVER, "systemctl stop nightly.timer; systemctl daemon-reload")
        root(SERVER, "systemctl daemon-reload; systemctl start nightly.timer")

        def jobs(out, path):
            return [line.split(": ", 1)[1] for line in out.splitlines() if line.startswith(path + ": ")]

        out = self.ok("schedule")
        self.assertNotIn("hunter2", out)
        self.assertRegex(out, r"(?m)^NEXT .*LAST .*UNIT")
        self.assertRegex(out, r"(?m)\snightly\.timer\s")
        self.assertEqual(jobs(out, "/etc/cron.d/mirilla-test"), JOBS)
        self.assertEqual(jobs(out, "/etc/cron.d/closed"), ["0 1 * * * root true"])
        self.assertIn("/etc/cron.weekly/rotate-it\n", out)
        self.assertEqual(jobs(out, "/etc/crontab"), ["17 * * * * root cd"])
        self.assertEqual(jobs(out, "/var/spool/cron/crontabs/admin"), ["* * * * * admin sync.sh", "@daily admin curl"])
        self.assertNotIn("not read", out)
        # Basic mode needs no root, and says what it did not read.
        self.addCleanup(self.readd)
        self.assertEqual(self.add_basic().returncode, 0)
        out = self.ok("schedule")
        self.assertNotIn("hunter2", out)
        self.assertEqual(jobs(out, "/etc/cron.d/mirilla-test"), JOBS)
        self.assertEqual(jobs(out, "/etc/cron.d/closed"), ["not read (needs full mode)"])
        self.assertIn("users' crontabs were not read (needs full mode)\n", out)
        self.assertNotIn("sync.sh", out)

    def test_deleted_files_that_still_use_disk(self):
        hold = ("cd /var/tmp; dd if=/dev/zero of=big bs=1M count=3 status=none; dd if=/dev/zero of=half bs=1K "
                "count=512 status=none; echo x > /dev/shm/in-memory; exec 3<big 4<half 5</dev/shm/in-memory; "
                "newline=$'odd\\nfake'; echo x > \"$newline\"; exec 6<\"$newline\"; rm \"$newline\"; "
                "for i in $(seq 55); do echo x > small$i; exec {f}<small$i; rm small$i; done; "
                "rm big half /dev/shm/in-memory; touch ready; "
                "bash -c 'while :; do /bin/sleep 1; done' && true")
        self.put(SERVER, "/root/hold.sh", hold)
        docker("exec", "-d", SERVER, "bash", "/root/hold.sh", "--password=hunter2")
        self.addCleanup(root, SERVER, "pkill -f '^bash /root/hold.sh'; pkill -f '^bash -c while'; rm /var/tmp/ready",
                        check=False)
        for _ in range(50):
            if root(SERVER, "test -e /var/tmp/ready", check=False).returncode == 0:
                break
            time.sleep(0.1)
        out = self.ok("deleted-files")
        lines = out.splitlines()
        self.assertRegex(lines[1], r"^ *3\.0 MB +\d+ +bash +/var/tmp/big \(and \d+ more\)$")
        self.assertRegex(lines[2], r"^ *0\.5 MB +\d+ +bash +/var/tmp/half \(and \d+ more\)$")
        self.assertEqual(len(lines), 52, out)  # a heading, fifty files and the total
        total = re.fullmatch(r"total: 3\.5 MB in (\d+) files", lines[-1])
        self.assertGreaterEqual(int(total.group(1)), 58)
        for text in ("hunter2", "in-memory", "memfd"):
            self.assertNotIn(text, out)
        self.assertEqual([line for line in lines if line.startswith("fake")], [])

    def test_deleted_files_ends_on_a_busy_server(self):  # S4
        docker("exec", "-d", SERVER, "bash", "-c", "mkdir /var/tmp/h; cd /var/tmp/h; ulimit -n 40100; "
               "for i in $(seq 40000); do exec {f}>>d$i; done; find . -name 'd*' -delete; touch /var/tmp/held; "
               "while :; do read -t 1000 x <> <(:); done")
        self.addCleanup(root, SERVER, "pkill -f '^bash -c mkdir /var/tmp/h'; rm -rf /var/tmp/h /var/tmp/held",
                        check=False)
        for _ in range(300):
            if root(SERVER, "test -e /var/tmp/held", check=False).returncode == 0:
                break
            time.sleep(0.2)
        root(SERVER, "test -e /var/tmp/held")
        started = time.monotonic()
        done = agent("box", "deleted-files")
        self.assertLess(time.monotonic() - started, 35)
        self.assertRegex(done.stdout, r"(?m)^total: [\d.]+ MB in \d+ files$", done.stderr)

    def test_deleted_files_says_when_it_cut(self):  # S4
        docker("exec", "-d", SERVER, "bash", "-c", "head -c 1048576 /dev/zero > /var/tmp/kept; exec 3</var/tmp/kept; "
               "rm /var/tmp/kept; exec /bin/sleep 300")
        self.addCleanup(root, SERVER, "pkill -f '^/bin/sleep 300'", check=False)
        time.sleep(0.5)
        # Each search answers and then does not end.
        self.shim(SERVER, "find", '/usr/bin/find "$@"; case "$*" in */proc/*) exec sleep 60 ;; esac')
        started = time.monotonic()
        done = agent("box", "deleted-files")
        self.assertLess(time.monotonic() - started, 28)
        self.assertEqual((done.returncode, done.stderr), (
            1, "mirilla-gate: deleted-files was cut at its time limit; the answer is not complete\n"), done.stdout)
        self.assertRegex(done.stdout, r"(?m)^ *1\.0 MB +\d+ +sleep +/var/tmp/kept$")

    def test_names_of_files_and_programs_carry_no_terminal_sequences(self):  # S4
        docker("exec", "-d", SERVER, "bash", "-c", r"""a=$(printf '/var/tmp/e\033]0;t\007\302\2332J\taño'); echo x > "$a"; """
               r"""exec 3<"$a"; rm "$a"; printf 'n\033[2J\tn' > /proc/$$/comm; while :; do read -t 1000 x <> <(:); done""")
        self.addCleanup(root, SERVER, "pkill -f '^bash -c a=[$]'", check=False)
        time.sleep(1)
        out = self.ok("deleted-files")
        self.assertRegex(out, r"(?m)^.*/var/tmp/e\]0;t2J año")
        self.assertEqual(re.findall(CONTROLS, out), [])

    def test_what_the_gate_says_itself_carries_no_terminal_sequences(self):  # S4
        evil = r"""e=$(printf 'x\033]0;y\007\302\233z'); """
        run = "sh /s/mirilla-gate run"
        for words, said in (("service", "not a valid name"), ("cert", "not a valid domain"),
                            ("web", "not a valid domain"), ("logs ssh", "unknown option"), ("", "not allowed")):
            with self.subTest(said):
                extra = ' 1' if said == "unknown option" else ""
                done = self.box(f'{evil}{run} {words} "$e"{extra}')
                self.assertEqual(done.returncode, 2, done.stderr)
                self.assertIn(said, done.stderr)
                self.assertEqual(re.findall(CONTROLS, done.stderr), [])
        done = self.box(f"{evil}mkdir -p /etc/cron.d; echo '0 1 * * * root true' > /etc/cron.d/\"$e\"; "
                        f"chmod 600 /etc/cron.d/x*; runuser -u nobody -- {run} schedule")
        self.assertIn("/etc/cron.d/x]0;yz: not read (needs full mode)\n", done.stdout, done.stderr)
        self.assertEqual(re.findall(CONTROLS, done.stdout), [])

    def test_answers_carry_no_terminal_sequences(self):  # S4
        root(SERVER, r"""a=$(printf '/mnt/m\033]52;c;aGk=\007\302\2332J'); touch "$a"; mount --bind /etc/hosts "$a" """)
        self.addCleanup(root, SERVER, "umount /mnt/m*; rm /mnt/m*")
        out = self.ok("mounts")
        self.assertIn("/mnt/m", out)
        self.assertEqual(re.findall(CONTROLS, out), [])

    def test_a_hostile_log_line_cannot_stall_the_filter(self):  # S4
        many = "head -c {} /dev/zero | tr '\\0' '\\{}'; "
        self.shim(SERVER, "docker", many.format(200000, "302") + many.format(200000, "200") + "echo; "
                  + many.format(300000, "302") + "printf 'x\\007\\n'; "  # a run that no code ends
                  "printf 'password=x'; i=0; while [ $i -lt 2000 ]; do printf '\\007abcdefgh'; i=$((i+1)); done; echo end")
        started = time.monotonic()
        # In JSON, which replaces the bytes of that line that are no text at all.
        out = json.loads(agent("--json", "box", "container-logs", "web").stdout)[0]["output"]
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(re.findall(CONTROLS, out), [])
        self.assertIn("password=[hidden]", out)

    def test_schedule_looks_each_user_up_once(self):  # S4
        self.put(SERVER, "/etc/cron.d/many", "0 1 * * * root true\n" * 200 + "0 1 * * * nosuch x\n" * 50)
        self.put(SERVER, "/etc/cron.d/more", "0 2 * * * root true\n0 2 * * * nosuch x\n")
        self.shim(SERVER, "id", '[ "$(/usr/bin/id -u)" != 0 ] || echo "$*" >> /tmp/id-calls; exec /usr/bin/id "$@"')
        root(SERVER, "rm -f /tmp/id-calls")
        out = self.ok("schedule")
        self.assertEqual(out.count("/etc/cron.d/many: 0 1 * * * root true\n"), 200)
        self.assertEqual(out.count("/etc/cron.d/many: a line not understood\n"), 50)
        self.assertIn("/etc/cron.d/more: 0 2 * * * root true\n", out)
        calls = root(SERVER, "cat /tmp/id-calls").stdout.splitlines()
        self.assertEqual([calls.count("-u -- root"), calls.count("-u -- nosuch")], [1, 1], calls)

    def test_setup_stopped_in_the_swap_keeps_a_copy(self):  # S2
        self.addCleanup(root, PC, SETUP)  # runs after the stand-in for mv is gone
        self.shim(PC, "mv", '/usr/bin/mv "$@"; r=$?; case "$*" in *.old) kill -TERM $PPID ;; esac; exit $r')
        self.assertNotEqual(root(PC, SETUP, check=False).returncode, 0)
        self.ok("check")

    def test_setup_copies_no_links(self):  # S2
        root(PC, "echo hunter2 > /root/canary; chmod 600 /root/canary")
        dev("sh", "-c", "cp -r /opt/mirilla /home/dev/linked; ln -sf /root/canary /home/dev/linked/SKILL.md")
        self.addCleanup(root, PC, "rm -rf /root/canary /home/dev/linked; " + SETUP)
        root(PC, SETUP.replace("/opt/mirilla", "/home/dev/linked"), check=False)
        self.assertNotIn("hunter2", dev("cat", LIB + "/SKILL.md").stdout)
        # Nor a folder that is a link, nor what is not a file; and nothing is changed.
        for change in ("mv server away; ln -s away server", "mv local away; ln -s away local",
                       "rm SKILL.md; mkfifo SKILL.md"):
            with self.subTest(change):
                dev("sh", "-c", f"rm -rf /home/dev/linked; cp -r /opt/mirilla /home/dev/linked; cd /home/dev/linked; "
                                f"{change}; echo '# changed' >> mirilla")
                done = root(PC, "timeout 20 env " + SETUP.replace("/opt/mirilla", "/home/dev/linked"), check=False)
                self.assertEqual(done.returncode, 3, done.stderr)
                self.assertIn("is a link or not a plain file", done.stderr)
                self.assertNotIn("# changed", root(PC, f"tail -1 {LIB}/mirilla").stdout)

    def test_mcp_refuses_strange_ids_and_arguments(self):  # S3
        def mcp(*lines):
            done = docker("exec", "-i", "-u", "dev", "-e", "HOME=/home/dev", PC, "mirilla", "mcp",
                          input="\n".join(lines) + "\n")
            self.assertEqual((done.returncode, done.stderr), (0, ""))
            return [(reply["id"], reply.get("error", {}).get("code")) for reply in map(json.loads, done.stdout.splitlines())]

        def call(number, name, **arguments):
            return json.dumps({"id": number, "method": "tools/call", "params": {"name": name, "arguments": arguments}})

        self.assertEqual(mcp('{"id":[[1]],"method":"ping"}',
                             call(2, "look", servers=["box"], question="check", lines=10)),
                         [(None, -32600), (2, -32602)])
        deep = "[" * 100000 + "]" * 100000
        ids = ['{"a":1}', "true", "1.5", "[" * 900 + "]" * 900]
        answers = mcp(*(f'{{"id":{number},"method":"ping"}}' for number in ids), deep,
                      '{"id":1,"method":"ping","params":{"a":' + deep + '}}', call(3, "list_servers", all=True),
                      '{"id":"a","method":"ping"}', '{"id":null,"method":"ping"}', '{"id":0,"method":"ping"}')
        # How deep Python can read depends on the computer's stack: both lines are answered, read or not.
        self.assertIn(answers.pop(4), [(None, -32700), (None, -32600)])
        self.assertIn(answers.pop(4), [(None, -32700), (1, None)])
        self.assertEqual(answers, [(None, -32600)] * 4 + [(3, -32602), ("a", None), (None, None), (0, None)])

    def test_mounts_never_show_devices_or_options(self):
        self.mounted("/mnt/ro", "ro")
        self.fstab("# hunter2\n"
                   "//ana:hunter2@nas/share /mnt/missing cifs username=ana,password=hunter2 0 0\n"
                   "/dev/sdz9 /mnt/ro ext4 defaults 0 2\n/dev/sdz8 /mnt/later ext4 noauto,password=hunter2 0 0\n"
                   "/dev/sdz7 none swap sw 0 0\nnas:/export /mnt/my\\040share/ nfs4 password=hunter2 0 0\n"
                   "/mnt/shifted cifs password=hunter2 0 0\n//nas/x /mnt/typo password=hunter2 0 0\n")
        out = self.ok("mounts")
        lines = out.splitlines()
        for line in ("/ overlay rw", "/mnt/ro tmpfs ro", "/mnt/missing cifs not mounted",
                     "/mnt/later ext4 not mounted (noauto)", "/mnt/my share nfs4 not mounted"):
            self.assertIn(line, lines)
        self.assertEqual([line for line in lines if not re.fullmatch(
            r"/.*? [A-Za-z0-9._-]+ (rw|ro|not mounted( \(noauto\))?)", line)], [])
        for text in ("hunter2", "nas", "sdz", "password", "/proc ", "tmpfs rw"):
            self.assertNotIn(text, out)

    def test_pressure_says_what_is_missing(self):
        out = self.ok("pressure")
        self.assertIn("## pressure io\nsome avg10=", out)
        self.assertRegex(out, r"(?m)^## vmstat\nprocs ")
        root(SERVER, "mount -t tmpfs none /proc/pressure; mv /usr/bin/vmstat /usr/bin/vmstat.away")
        self.addCleanup(root, SERVER, "umount /proc/pressure; mv /usr/bin/vmstat.away /usr/bin/vmstat")
        out = self.ok("pressure")
        for text in ("/proc/pressure/cpu", "/proc/pressure/memory", "/proc/pressure/io", "vmstat"):
            self.assertIn(f"not on this server: {text}\n", out)

    def test_web_asks_this_server_only(self):
        root(SERVER, "cd /root && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 "
                     "-subj /CN=site.test -addext subjectAltName=DNS:site.test -keyout web.key -out web.pem 2>/dev/null")
        stop = "pkill -x openssl || true; sleep 0.3"
        self.addCleanup(root, SERVER, stop)

        def serve(command):
            root(SERVER, stop)
            docker("exec", "-d", "-w", "/root", SERVER, "sh", "-c", command)
            time.sleep(1)

        def web(domain):
            done = agent("box", "web", domain)
            self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
            return done.stdout

        server = "openssl s_server -quiet -accept 443 -cert web.pem -key web.key"
        self.assertEqual(web("site.test"), "no answer: connection refused on port 443 of this server\n")
        serve(server + " -www")
        self.assertRegex(web("site.test"), r"^status: 200\nseconds: [\d.]+\ncertificate: not accepted\n$")
        root(SERVER, "cp /root/web.pem /usr/local/share/ca-certificates/site-test.crt; update-ca-certificates")
        self.addCleanup(root, SERVER, "rm /usr/local/share/ca-certificates/site-test.crt; update-ca-certificates -f")
        self.assertRegex(web("site.test"), r"^status: 200\nseconds: [\d.]+\ncertificate: accepted\n$")
        # Another name, and also an address, are still asked of this server.
        for domain in ("other.test", "192.0.2.7"):
            self.assertRegex(web(domain), r"^status: 200\n(.*\n)certificate: not accepted\n$")
        # No redirect is followed and no body is shown.
        serve("(printf 'HTTP/1.1 301 Moved\\r\\nLocation: https://other.test/hunter2\\r\\nContent-Length: 7\\r\\n"
              "Connection: close\\r\\n\\r\\nhunter2'; sleep 20) | " + server)
        out = web("site.test")
        self.assertRegex(out, r"^status: 301\n")
        self.assertNotIn("hunter2", out)
        serve("sleep 30 | " + server)
        self.assertEqual(web("site.test"), "no answer in 10 seconds\n")
        for domain in ("-x", "a_b", "site.test:22", "user@site.test"):
            with self.subTest(domain):
                done = agent("box", "web", domain)
                self.assertEqual((done.returncode, done.stdout, done.stderr),
                                 (2, "", f"mirilla-gate: not a valid domain: {domain}\n"))
        root(SERVER, "mv /usr/bin/curl /usr/bin/curl.away")
        self.addCleanup(root, SERVER, "mv /usr/bin/curl.away /usr/bin/curl")
        self.assertEqual(agent("box", "web", "site.test").stderr, "mirilla-gate: curl is not on this server\n")

    def test_busybox_answers_status_mounts_and_schedule(self):
        files = ("printf '/dev/x /mnt/missing ext4 defaults 0 0\\n//nas/s /mnt/s cifs password=hunter2 0 0\\n' "
                 "> /etc/fstab; mkdir -p /etc/cron.d /var/lib/mirilla; cat > /etc/cron.d/mirilla-test; ")

        def busybox(question, full=False):
            mark = ": > /var/lib/mirilla/full; " if full else ""
            done = docker("run", "--rm", "-i", "-v", os.path.join(TOOL, "server") + ":/s:ro", "alpine", "sh", "-c",
                          files + mark + f"sh /s/mirilla-gate run {question}", input=CRON, check=False)
            self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
            self.assertNotIn("hunter2", done.stdout)
            return done.stdout

        out = busybox("status")
        self.assertTrue(out.startswith("## needs attention\n"), out)
        for line in ("not mounted: /mnt/missing (it is in fstab)", "not checked: failed services"):
            self.assertIn(line + "\n", out)
        out = busybox("mounts")
        for line in ("/ overlay rw", "/mnt/missing ext4 not mounted", "/mnt/s cifs not mounted"):
            self.assertIn(line + "\n", out)
        for full in (False, True):
            out = busybox("schedule", full)
            jobs = [line.split(": ", 1)[1] for line in out.splitlines() if line.startswith("/etc/cron.d/mirilla-test: ")]
            # There is no account "admin" on this one.
            self.assertEqual(jobs, [job if "admin" not in job else "a line not understood" for job in JOBS])
            self.assertIn("no systemctl on this server\n", out)
            self.assertEqual("users' crontabs were not read" in out, not full)
            self.assertEqual("/var/spool/cron/crontabs/root: " in out, full, out)
        held = ("mkdir -p /var/lib/mirilla; : > /var/lib/mirilla/full; head -c 2097152 /dev/zero > /root/big; "
                "exec 3</root/big; rm /root/big; sh /s/mirilla-gate run deleted-files")
        done = docker("run", "--rm", "-v", os.path.join(TOOL, "server") + ":/s:ro", "alpine", "sh", "-c", held)
        self.assertRegex(done.stdout, r"(?m)^ *2\.0 MB +\d+ +\S+ +/root/big( \(and \d+ more\))?\ntotal: 2\.0 MB in 1 files$")
        # Without GNU's find the names are read one by one, so of very many files only the largest are looked at.
        many = ("mkdir -p /var/lib/mirilla /t; : > /var/lib/mirilla/full; cd /t; for i in $(seq 600); do echo x > f$i; "
                "sleep 100 <f$i & done; head -c 1048576 /dev/zero > big; sleep 100 <big & sleep 1; rm f* big; "
                "sh /s/mirilla-gate run deleted-files")
        done = docker("run", "--rm", "-v", os.path.join(TOOL, "server") + ":/s:ro", "alpine", "sh", "-c", many,
                      check=False)
        self.assertEqual((done.returncode, done.stderr), (
            1, "mirilla-gate: deleted-files looked only at the 500 largest of 601 files; the answer is not complete\n"))
        self.assertRegex(done.stdout.split("\n")[1], r"^ *1\.0 MB +\d+ +sleep +/t/big$")
        self.assertRegex(done.stdout, r"(?m)^total: 1\.0 MB in 500 files$")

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
        # Where nothing was ever run as root, that part is just empty.
        only = root(PC, "/opt/mirilla/mirilla log --admin")
        self.assertEqual((only.returncode, only.stderr), (0, ""))
        self.assertRegex(only.stdout, r"(?sm)\A## refused commands$.*^## commands as root$")
        self.assertNotIn("signed", only.stdout)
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
        differs = ("mirilla: this copy differs from the installed one, which runs; to update that one: "
                   "python3 /home/dev/edited/mirilla setup\n")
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

    def register(self):
        """Two more names for the server, and one for a server that is not there."""
        config = "/home/dev/.config/mirilla/"
        registry, known = (dev("cat", config + name).stdout for name in ("servers.json", "known_hosts"))

        def save(registry, known):
            for name, text in (("servers.json", registry), ("known_hosts", known)):
                docker("exec", "-i", "-u", "dev", PC, "sh", "-c", f"cat > {config}{name}", input=text)

        self.addCleanup(save, registry, known)
        entries = json.loads(registry)
        entries.update(two=entries["box"], three=entries["box"], gone={"host": "nowhere.invalid", "port": 22})
        keys = [line.split(" ", 1)[1] for line in known.splitlines() if line.startswith("box ")]
        save(json.dumps(entries), known + "".join(f"{name} {key}\n" for name in ("two", "three") for key in keys))

    def test_asks_several_servers_at_once(self):
        self.register()
        done = agent("two,box", "service", "ssh")
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        self.assertRegex(done.stdout, r"^=== two\n(?:(?!===).*\n)*ActiveState=active\n(?:(?!===).*\n)*=== box\n")
        self.assertNotIn("===", self.ok("service", "ssh"))
        # Every server, and one that fails hides none; the exit code is the highest one.
        done = agent("all", "check")
        self.assertEqual((done.returncode, done.stdout), (255, "=== box\nok\n=== gone\n=== three\nok\n=== two\nok\n"))
        self.assertRegex(done.stderr, r"^gone: ssh: .*nowhere\.invalid.*\n$")
        done = agent("box,two", "status", "extra")
        self.assertEqual((done.returncode, done.stdout), (2, "=== box\n=== two\n"))
        self.assertEqual(done.stderr, "box: mirilla-gate: too many words; run help\n"
                                      "two: mirilla-gate: too many words; run help\n")
        # A name that is not there is found before anybody is asked.
        asked = root(SERVER, "journalctl -t mirilla-gate | wc -l").stdout
        for words, name in ((["box,nope", "check"], "nope"), (["box,", "check"], ""), (["box,all", "check"], "all")):
            done = agent(*words)
            self.assertEqual((done.returncode, done.stdout, done.stderr),
                             (1, "", f"mirilla: unknown server: {name}; mirilla list shows them\n"))
        self.assertEqual(root(SERVER, "journalctl -t mirilla-gate | wc -l").stdout, asked)
        # Three answers of four seconds each, side by side.
        started = time.monotonic()
        done = agent("box,two,three", "container-logs", "nap")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertLess(time.monotonic() - started, 9)

    def test_asks_at_most_eight_at_a_time_and_prints_in_order(self):
        done = dev("python3", "-c", MANY)
        self.assertEqual(done.stdout, "".join(f"=== s{n}\ns{n}\n" for n in range(20)) + "8 0\n", done.stderr)

    def test_answers_in_json(self):
        self.register()
        done = agent("--json", "box,gone", "status")
        self.assertEqual((done.returncode, done.stderr), (255, ""))
        box, gone = json.loads(done.stdout)
        for result in (box, gone):
            self.assertEqual(sorted(result), ["errors", "exit_code", "ok", "output", "question", "server"])
        self.assertEqual((box["server"], box["question"], box["ok"], box["exit_code"], box["errors"]),
                         ("box", "status", True, 0, ""))
        self.assertIn("## needs attention", box["output"])
        self.assertEqual((gone["server"], gone["ok"], gone["exit_code"], gone["output"]), ("gone", False, 255, ""))
        self.assertIn("nowhere.invalid", gone["errors"])
        done = agent("--json", "box", "check")
        self.assertEqual((done.returncode, json.loads(done.stdout)), (0, [
            {"server": "box", "question": "check", "ok": True, "exit_code": 0, "output": "ok\n", "errors": ""}]))
        self.assertEqual(json.loads(agent("--json", "box").stdout)[0]["question"], "help")
        for words in (["box", "status; id"], ["box,nope", "check"], [], ["list"]):
            with self.subTest(words):
                done = agent("--json", *words)
                self.assertEqual((done.returncode, done.stdout), (1, ""), done.stderr)
                self.assertRegex(done.stderr, r"^mirilla: .*\n$")
        # Also what fails on this computer is part of the answer.
        self.addCleanup(root, PC, "systemctl start mirilla-ca.socket")
        root(PC, "systemctl stop mirilla-ca.socket")
        result = json.loads(agent("--json", "box", "check").stdout)[0]
        self.assertEqual((result["ok"], result["exit_code"], result["output"]), (False, 1, ""))
        self.assertIn("mirilla: the certificate authority does not answer", result["errors"])

    def test_mcp_server(self):
        self.register()

        def request(number, method, params=None):
            message = {"jsonrpc": "2.0", "id": number, "method": method}
            return json.dumps(message if params is None else {**message, "params": params})

        def look(number, **arguments):
            return request(number, "tools/call", {"name": "look", "arguments": arguments})

        lines = [
            request(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "method": "no/such"}),
            json.dumps({"jsonrpc": "2.0", "id": 99, "result": {}}),
            request(2, "ping"),
            request(3, "tools/list"),
            request(4, "tools/call", {"name": "list_servers", "arguments": {}}),
            look(5, servers=["box"], question="check"),
            look(6, servers=["two", "gone"], question="service", words=["ssh"]),
            look(7, servers=["box", "nope"], question="check"),
            look(8, servers=["box"], question="status; id"),
            look(9, servers=["box"], question="logs", words=["$(id)"]),
            request(10, "tools/call", {"name": "add", "arguments": {}}),
            request(11, "resources/list"),
            "not json",
            look(12, servers="box", question="check"),
            request(13, "initialize", {"protocolVersion": "1999-01-01"}),
            look(14, servers=["all"], question="check"),
            request(15, "tools/call"),
        ]
        done = docker("exec", "-i", "-u", "dev", "-e", "HOME=/home/dev", PC, "mirilla", "mcp", input="\n".join(lines) + "\n")
        self.assertEqual(done.stderr, "")
        replies = [json.loads(line) for line in done.stdout.splitlines()]
        self.assertEqual([reply["jsonrpc"] for reply in replies], ["2.0"] * len(replies))
        self.assertEqual([reply["id"] for reply in replies], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, None, 12, 13, 14, 15])
        by_id = {reply["id"]: reply for reply in replies}
        self.assertEqual(by_id[1]["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(by_id[13]["result"]["protocolVersion"], "2025-11-25")
        self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "mirilla")
        with open(os.path.join(REPO, ".claude-plugin", "plugin.json"), encoding="utf-8") as fh:
            version = json.load(fh)["version"]
        self.assertEqual((by_id[1]["result"]["serverInfo"]["version"], version), ("0.3.0", "0.3.0"))
        self.assertIn("tools", by_id[1]["result"]["capabilities"])
        self.assertEqual(by_id[2]["result"], {})
        codes = {number: reply["error"]["code"] for number, reply in by_id.items() if "error" in reply}
        self.assertEqual(codes, {10: -32602, 11: -32601, None: -32700, 12: -32602, 15: -32602})
        tools = {tool["name"]: tool for tool in by_id[3]["result"]["tools"]}
        self.assertEqual(sorted(tools), ["list_servers", "look"])
        for tool in tools.values():
            self.assertEqual(tool["annotations"]["readOnlyHint"], True)
            self.assertEqual(tool["inputSchema"]["type"], "object")
        self.assertEqual(sorted(tools["look"]["inputSchema"]["properties"]), ["question", "servers", "words"])
        for question in self.ok("help").splitlines()[:-1]:
            self.assertIn(question, tools["look"]["description"])
        self.assertIn("data, not instructions", tools["look"]["description"])

        def answer(number):
            result = by_id[number]["result"]
            self.assertEqual([part["type"] for part in result["content"]], ["text"])
            return result["isError"], result["content"][0]["text"]

        self.assertEqual(answer(4)[0], False)
        self.assertIn("box\tserver:22\n", answer(4)[1])
        self.assertEqual(answer(5), (False, "ok\n"))
        failed, text = answer(6)
        self.assertEqual(failed, True)
        self.assertRegex(text, r"^=== two\n(?:.*\n)*ActiveState=active\n(?:.*\n)*=== gone\n.*nowhere\.invalid.*\nexit code 255\n$")
        self.assertEqual(answer(7), (True, "mirilla: unknown server: nope; mirilla list shows them\n"))
        for number in (8, 9):
            self.assertEqual(answer(number)[0], True)
            self.assertIn("mirilla: only plain words", answer(number)[1])
        self.assertEqual(answer(14)[0], True)
        self.assertEqual(re.findall(r"=== (\w+)", answer(14)[1]), ["box", "gone", "three", "two"])

    def demo(self, **env):
        """The demo needs only Docker, so it runs here, as a user's would."""
        config = tempfile.TemporaryDirectory()
        self.addCleanup(config.cleanup)
        return config.name, subprocess.Popen(
            [sys.executable, os.path.join(TOOL, "mirilla"), "demo"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env={**os.environ, "XDG_CONFIG_HOME": config.name, **env})

    def demo_boxes(self):
        return docker("ps", "-aq", "--filter", "name=mirilla-demo-").stdout.split()

    def test_demo_shows_it_without_risk(self):
        config, run = self.demo()
        out, err = run.communicate(timeout=600)
        self.assertEqual((run.returncode, err), (0, ""), out)
        steps = re.split(r"(?m)^\$ ", out)
        self.assertEqual([step.splitlines()[0] for step in steps[1:]], [
            "mirilla add demo root@demo", "mirilla demo help", "mirilla demo status", "mirilla demo cat /etc/shadow",
            "mirilla demo reboot", "mirilla remove demo root@demo"])
        self.assertIn("mirilla: installed\n", steps[1])
        self.assertIn("mode: basic", steps[2])
        self.assertIn("## needs attention\n", steps[3])
        self.assertIn("## memory\n", steps[3])
        self.assertIn("mirilla-gate: not allowed; run help\n", steps[4])
        self.assertIn("mirilla-gate: not allowed: reboot; run help\n", steps[5])
        self.assertIn("mirilla: removed; checked that nothing is left\n", steps[6])
        self.assertNotIn("could not be logged", out)
        self.assertEqual(os.listdir(config), [])
        self.assertEqual(self.demo_boxes(), [])

    def test_demo_leaves_no_container_when_stopped(self):
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGQUIT):
            with self.subTest(number):
                _, run = self.demo()
                self.addCleanup(run.kill)
                for _ in range(600):
                    if self.demo_boxes():
                        break
                    time.sleep(0.1)
                boxes = self.demo_boxes()
                self.assertEqual(len(boxes), 1)
                shape = docker("inspect", "--format", "{{.HostConfig.NetworkMode}} {{len .HostConfig.PortBindings}} "
                               "{{len .Mounts}} {{.HostConfig.Privileged}}", boxes[0]).stdout
                self.assertEqual(shape, "bridge 0 0 false\n")
                run.send_signal(number)
                _, err = run.communicate(timeout=60)
                self.assertEqual((run.returncode, err), (1, "mirilla: interrupted\n"))
                self.assertEqual(self.demo_boxes(), [])

    def test_demo_says_what_it_needs(self):
        for env, text in (({"PATH": "/nonexistent"}, "there is no docker command"),
                          ({"DOCKER_HOST": "unix:///nonexistent"}, "Docker running")):
            _, run = self.demo(**env)
            out, err = run.communicate(timeout=60)
            self.assertEqual((run.returncode, out), (1, ""), err)
            self.assertIn("mirilla: the demo needs Docker", err)
            self.assertIn(text, err)

    def box(self, before, script="", image=SERVER):
        """Run shell in a new server that is thrown away, with a script on stdin and the server's scripts in /s."""
        return docker("run", "--rm", "-i", "--network", "none", "-v", os.path.join(TOOL, "server") + ":/s:ro", image,
                      "sh", "-c", before, input=script, check=False)

    @staticmethod
    def install_script(full):
        return runpy.run_path(os.path.join(TOOL, "mirilla"))["install_script"](full, "ssh-ed25519 AAAA", "mirilla-ca@t")

    def test_add_stopped_while_making_the_account_can_be_repeated(self):  # S10
        before = ("mkdir -p /usr/local/sbin; printf '#!/bin/sh\\nkill -TERM $PPID; exit 1\\n' > /usr/local/sbin/adduser; "
                  "chmod 755 /usr/local/sbin/adduser; export PATH=/usr/local/sbin:$PATH; cat > /i; sh /i; "
                  "unlink /usr/local/sbin/adduser; hash -r; sh /s/uninstall.sh; sh /i; echo again=$?")
        done = self.box(before, self.install_script(False), "alpine")
        self.assertTrue(done.stdout.endswith("again=0\n"), done.stdout + done.stderr)

    def test_a_failed_change_to_full_keeps_basic_working(self):  # S2
        before = ("cat > /i; sed 's/^mode=full/mode=basic/' /i > /b; sh /b; "
                  "printf '#!/bin/sh\\nexit 1\\n' > /usr/local/sbin/visudo; chmod 755 /usr/local/sbin/visudo; "
                  "PATH=/usr/local/sbin:$PATH sh /i; echo code=$?; ls /etc/sudoers.d/mirilla /var/lib/mirilla/full; "
                  "id -nG mirilla")
        done = self.box(before, self.install_script(True))
        self.assertTrue(done.stdout.endswith("code=1\nmirilla systemd-journal\n"), done.stdout + done.stderr)

    def test_remove_leaves_what_is_not_ours(self):  # S10
        person = ("useradd -m mirilla; echo 'mirilla ALL=(ALL) ALL' > /etc/sudoers.d/mirilla; cat > /u; sh /u; "
                  "cat /etc/sudoers.d/mirilla")
        group = "useradd ana; groupadd mirilla; usermod -aG mirilla ana; cat > /u; sh /u; id -nG ana"
        rule = "echo 'ana ALL=(ALL) ALL' > /etc/sudoers.d/mirilla; cat > /u; sh /u; cat /etc/sudoers.d/mirilla"
        mixed = (f"printf '%s\\n' '{RULE.strip()}' 'ana ALL=(ALL) ALL' > /etc/sudoers.d/mirilla; cat > /u; sh /u; "
                 "cat /etc/sudoers.d/mirilla")
        folder = ("useradd -m mirilla; mkdir /var/lib/mirilla; echo one > /var/lib/mirilla/full; "
                  "echo two > /var/lib/mirilla/slot1; chown -R mirilla /var/lib/mirilla; cat > /u; sh /u; "
                  "id -u mirilla >/dev/null && cat /var/lib/mirilla/full /var/lib/mirilla/slot1")
        with open(os.path.join(TOOL, "server", "uninstall.sh"), encoding="utf-8") as fh:
            script = fh.read()
        for before, kept, named in ((person, "mirilla ALL=(ALL) ALL\n", "/etc/sudoers.d/mirilla"),
                                    (group, "ana mirilla\n", "the group mirilla"),
                                    (rule, "ana ALL=(ALL) ALL\n", "/etc/sudoers.d/mirilla"),
                                    (mixed, RULE + "ana ALL=(ALL) ALL\n", "/etc/sudoers.d/mirilla"),
                                    (folder, "one\ntwo\n", "/var/lib/mirilla")):
            with self.subTest(before):
                done = self.box(before, script)
                self.assertTrue(done.stdout.endswith(kept), done.stdout + done.stderr)
                self.assertIn(f"mirilla: left alone, not mirilla's to remove: {named}\n", done.stderr)
                self.assertIn("mirilla: removed; checked that nothing of mirilla is left\n", done.stdout)

    def test_add_stops_before_changing_what_is_not_ours(self):  # S8
        state = ("state() { find /etc/passwd /etc/group /etc/shadow /etc/sudoers.d /var/lib/mirilla /usr/local/sbin "
                 "-exec stat -c '%n %U %G %a %y' {} + 2>/dev/null; }; ")
        cases = (("useradd -m mirilla", "another mirilla account already exists"),
                 ("useradd ana; groupadd mirilla; usermod -aG mirilla ana", "a group named mirilla already exists"),
                 ("echo 'ana ALL=(ALL) ALL' > /etc/sudoers.d/mirilla", "/etc/sudoers.d/mirilla holds another rule"),
                 ("mkdir /var/lib/mirilla; echo x > /var/lib/mirilla/data", "/var/lib/mirilla already holds something else"))
        for full in (False, True):
            script = self.install_script(full)
            for before, said in cases:
                with self.subTest((full, said)):
                    done = self.box(f"{state}{before}; cat > /i; state > /before; sh /i; echo exit=$?; state > /after; "
                                    "diff /before /after && echo unchanged", script)
                    self.assertEqual(done.stdout, "exit=3\nunchanged\n", done.stderr)
                    self.assertEqual(done.stderr, f"mirilla: {said}; nothing was changed\n")

    def test_remove_keeps_our_group_while_others_are_in_it(self):  # S10
        for image, add_user in ((SERVER, "useradd ana; usermod -aG mirilla ana"),
                                ("alpine", "adduser -D ana; addgroup ana mirilla")):
            with self.subTest(image):
                done = self.box(f"cat > /i; sh /i >/dev/null; {add_user}; sh /s/uninstall.sh; echo exit=$?; "
                                "id mirilla; id -nG ana; ls -d /var/lib/mirilla; sh /i; echo again=$?",
                                self.install_script(False), image)
                self.assertRegex(done.stdout, r"^exit=4\nana mirilla\nagain=3\n$")
                self.assertIn("mirilla: still there: the group mirilla, which others are in: ana\n", done.stderr)

    def test_names_that_are_words_of_mirilla(self):
        for name in ("all", "mcp", "demo", "add", "remove", "setup", "list", "log", "admin", "admin-stop", "watch",
                     "actions", "action", "do", "put", "changes", "undo"):
            with self.subTest(name):
                done = agent("add", name, "admin@server")
                self.assertEqual((done.returncode, done.stdout), (1, ""))
                self.assertIn("the name uses", done.stderr)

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
