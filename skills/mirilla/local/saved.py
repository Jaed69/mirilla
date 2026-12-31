"""What admin-run does besides one command: saved actions, and files changed with a copy kept.

admin-run loads it and hands itself over as "core". All of it asks every time: it never uses nor gives the minutes
of an approval. What a request says and what a server answers are both data that may be hostile."""

import base64
import collections
import contextlib
import difflib
import hashlib
import json
import os
import re
import secrets
import time

ACTIONS = "/etc/mirilla/actions"
PROGRAM = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "server", "files.sh")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,30}")
ID = re.compile(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{6}")
BIGGEST = 204800  # bytes of a file
MOST_LINES = 400  # changed lines a window shows well
SECONDS = 120  # for the server to read or write
# Keys, passwords and our own files: only "mirilla admin" touches them.
SECRET = re.compile(r"""/(etc/(shadow|gshadow|sudoers|security/opasswd|mirilla)|var/(lib|backups)/mirilla
    |usr/local/(sbin/mirilla-|lib/mirilla)|(proc|sys|dev)/)
    |.*/(\.ssh|\.gnupg|private)(/|$)
    |.*/(g?shadow(-|\.[^/]*)?|id_(?![^/]*\.pub$)[^/]*|[^/]*[_.]key)$""", re.VERBOSE)
# The one answer for whatever happens once a file was read: it tells nothing of it.
UNSEEN = ("nothing was written: the user did not approve it, or the change could not be shown. A file can be changed "
          "this way if it is text of up to 200 KB without symbols, with up to 400 changed lines and "
          "no 20 spaces in a row near them, in folders that only root can change; mirilla log says why. Do not ask again unless the user says so")


class Told(Exception):
    """A reason the caller may hear although a file was read."""


class Request:
    def __init__(self, core, client, uid, caller, asked, began, held):
        self.core, self.client, self.uid, self.caller = core, client, uid, caller
        self.asked, self.began, self.held = asked, began, held
        self.name = asked.get("server")
        if not (isinstance(self.name, str) and NAME.fullmatch(self.name)):
            raise core.Refused("the name of the server is not valid")
        self.listed, self.host, self.port = core.server(self.name)
        self.why = None

    def reason(self):
        """Why, in the caller's words, held to the same rules as for a command."""
        self.why = self.core.checked({"server": self.name, "why": self.asked.get("why"), "command": "true"})[1]
        return self.why

    def where(self):
        return f"{self.name} ({self.host}, port {self.port})"

    def show(self, text, button):
        code, _ = self.core.window(self.client, self.uid, self.name, text, f"--ok-label={button}",
                                   f"--cancel-label={self.core.DENY}")
        if code != 0:
            raise self.core.Refused("the user did not approve it, or the window could not open (see mirilla log); "
                                    "do not ask again unless the user says so")

    def password(self, summary):
        self.core.password(self.client, self.caller, summary)

    def still(self):
        """Since the last window or password: the caller waits, the server is the same, nobody said stop."""
        self.core.gone(self.client)
        self.core.unmoved(self.name, self.listed)
        if self.core.stopped_since(self.began):
            raise self.core.Refused("stopped with mirilla admin-stop")

    def on_server(self, words, given=None):
        """Run the fixed program as root there. Gives its exit code and what it said."""
        core, out, err = self.core, bytearray(), bytearray()

        def take(kind, chunk):
            (out if kind == "out" else err).extend(chunk)
            if len(out) + len(err) > 4 * BIGGEST:
                raise core.Refused("the server answered more than expected")

        with open(PROGRAM, encoding="utf-8") as fh:
            program = "".join(line for line in fh if not line.lstrip().startswith("# "))  # the server logs it
        if not all(re.fullmatch(r"[A-Za-z0-9+/=-]+", word) for word in words):  # never shell text
            raise core.Refused("incomplete request")
        command = f"set -- {' '.join(words)}\n{program}"
        with core.running(self.name):
            # Counted before this look: admin-stop either sees the mark or is seen here.
            if core.stopped_since(self.began):
                raise core.Refused("stopped with mirilla admin-stop")
            code = core.run(self.client, self.name, self.listed, self.host, self.port, command, self.began,
                            given, take, SECONDS)
        said = " ".join(err.decode(errors="replace").split())[:300]
        if said:
            core.note(f"{self.name} said: {json.dumps(said)}")
        return code, bytes(out), said

    def answer(self, text):
        self.core.answer(self.client, out=base64.b64encode(text.encode()).decode())
        return 0


def encoded(text):
    return base64.b64encode(text.encode()).decode()


def digest(data):
    return "new" if data is None else hashlib.sha256(data).hexdigest()


# Saved actions: only on this computer.

def action_of(r):
    action = r.asked.get("action")
    if not (isinstance(action, str) and NAME.fullmatch(action)):
        raise r.core.Refused("the name of the action is not valid: lowercase letters, numbers and dashes")
    return action


DAMAGED = "(damaged, it cannot be shown)", "(unknown)"


def saved(r, action, damaged=None):
    """The command and why of a saved action, or None. For a damaged one, what is given for it, or a refusal."""
    try:
        with open(os.path.join(ACTIONS, r.name, action), encoding="utf-8") as fh:
            entry = json.load(fh)
        r.core.checked({"server": r.name, "why": entry.get("why"), "command": entry.get("command")})
    except FileNotFoundError:
        return None
    except (ValueError, RecursionError, AttributeError, r.core.Refused):
        if damaged:
            return damaged
        raise r.core.Refused(f"the saved action {action} is damaged; remove it and add it again") from None
    return entry["command"], entry["why"]


def existing(r, action, damaged=None):
    entry = saved(r, action, damaged)
    if not entry:
        raise r.core.Refused(f"there is no saved action {action} for {r.name}; mirilla actions shows them")
    return entry


def shown_command(command):
    lines = command.count("\n") + 1
    return f"Command: {lines} line{'s' * (lines > 1)}, {len(command)} characters. Read it to the end.\n\n{command}\n"


def unchanged(r, action, before):
    if saved(r, action, DAMAGED) != before:
        raise r.core.Refused("the saved action changed while the user was asked, so nothing was done; ask again")


def do(r):
    action, why = action_of(r), r.reason()
    with r.core.asking():
        before = existing(r, action)
        command, saved_for = before
        r.show(f"An agent asks to run the saved action {action} AS ROOT on {r.where()}.\n\n"
               f"Saved for: {saved_for}\nWhy now, in its own words: {why}\n\n{shown_command(command)}", r.core.ONCE)
        r.password(f"the saved action {action} on {r.name}: {r.core.short(command)}")
        r.still()
        unchanged(r, action, before)

    def act():
        r.held.enter_context(r.core.running(r.name))
        if r.core.stopped_since(r.began):
            r.core.note(f"refused on {r.name}: the saved action {action}: stopped with mirilla admin-stop")
            raise r.core.Refused("stopped with mirilla admin-stop")
        r.core.note(f"saved action {action} on {r.name}")
        return r.core.execute(r.client, r.uid, r.name, r.listed, r.host, r.port, command, "once", r.began, r.held)

    return act


def add_action(r):
    action, why = action_of(r), r.reason()
    command = r.core.checked({"server": r.name, "why": why, "command": r.asked.get("shell")})[2]
    with r.core.asking():
        before = saved(r, action, DAMAGED)
        replaces = f"It replaces this command:\n\n{before[0]}\n\n" if before else ""
        r.show(f"An agent asks to SAVE an action for {r.where()}. Nothing runs now.\n\n"
               f"Action: {action}\nWhat it is for, in its own words: {why}\n"
               f"Running it later asks you every time.\n\n{replaces}{shown_command(command)}", r.core.ONCE)
        r.password(f"save the action {action} for {r.name}: {r.core.short(command)}")
        r.still()
        unchanged(r, action, before)
        folder = os.path.join(ACTIONS, r.name)
        os.makedirs(folder, exist_ok=True)
        os.chmod(folder, 0o755)
        path = os.path.join(folder, action)
        with open(path + ".new", "w", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), 0o644)
            json.dump({"command": command, "why": why}, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(path + ".new", path)
    r.core.note(f"saved on {r.name}, action {action}: {json.dumps(command)}")
    return lambda: r.answer(f"saved: {action} on {r.name}\n")


def remove_action(r):
    action, why = action_of(r), r.reason()
    with r.core.asking():
        before = existing(r, action, DAMAGED)
        command, saved_for = before
        r.show(f"An agent asks to REMOVE a saved action of {r.where()}.\n\nAction: {action}\nSaved for: {saved_for}\n"
               f"Why, in its own words: {why}\n\n{shown_command(command)}", "Remove it")
        r.password(f"remove the saved action {action} of {r.name}: {r.core.short(command)}")
        r.still()
        unchanged(r, action, before)
        os.unlink(os.path.join(ACTIONS, r.name, action))
        with contextlib.suppress(OSError):  # others are left
            os.rmdir(os.path.join(ACTIONS, r.name))
    r.core.note(f"removed on {r.name}, action {action}")
    return lambda: r.answer(f"removed: {action} on {r.name}\n")


# Files.

def checked_path(core, path):
    if not (isinstance(path, str) and len(path) <= 200 and core.SHOWN.fullmatch(path) and "   " not in path
            and path.startswith("/") and not path.startswith("//") and path != "/" and os.path.normpath(path) == path):
        raise core.Refused("the file is a full path, written plainly, of up to 200 characters")
    if SECRET.match(path):
        raise core.Refused("that path holds keys or passwords, or is mirilla's: use mirilla admin")
    return path


def text_of(core, data):
    """A file as a window can show it for sure, or why it cannot."""
    try:
        text = data.decode()
    except UnicodeDecodeError:
        text = None
    if text is None or not all(core.SHOWN.fullmatch(line) for line in re.split("[\t\n]", text)):
        raise core.Refused("it is not text a window can show for sure: no colours or symbols")
    if "PRIVATE KEY-----" in text:
        raise core.Refused("it is not text to show: it holds a private key")
    return text


def difference(core, old, new):
    """The whole unified diff, after how much it changes. A file that is not there is None."""
    before, after = ((text or "").splitlines(True) for text in (old, new))
    counted, wanted = collections.Counter(before), collections.Counter(after)
    least = sum(((counted - wanted) + (wanted - counted)).values())
    if least > MOST_LINES:  # said at once: comparing them would take long, with everybody else waiting
        raise core.Refused(f"at least {least} changed lines, more than a window shows well ({MOST_LINES})")
    lines = [line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"
             for line in difflib.unified_diff(before, after, "now", "after")]
    removed, added = (sum(line[0] == sign for line in lines[2:]) for sign in "-+")
    changed = removed + added
    if changed > MOST_LINES:
        raise core.Refused(f"{changed} changed lines, more than a window shows well ({MOST_LINES})")
    text = "".join(lines)
    if " " * 20 in text or any(len(line) > 4000 for line in text.split("\n")):
        raise core.Refused("a line of the difference has long blanks or is too long, which could hide a part")
    counts = f"{removed} removed, {added} added (lines)."
    if "\t" in text:  # no file taken here can hold this sign itself
        text, counts = text.replace("\t", "⇥"), counts + " ⇥ stands for a tab."
    return f"{counts}\n\n{text or '(the file is empty)'}"


def state_of(line):
    """What the server says is there: None for no file, else its mode, owner and group."""
    if line == "new":
        return None
    found = re.fullmatch(r"file ([0-7]{3,4}) ([0-9]{1,10}) ([0-9]{1,10})", line)
    if not found:
        raise ValueError("the server's answer was not understood")
    return found.groups()


def content_of(state, line):
    if state is None:
        return None
    data = base64.b64decode(line, validate=True)
    if len(data) > BIGGEST:
        raise ValueError("the server sent more than 200 KB")
    return data


def lines_of(code, out, said, many):
    """What the server showed, as so many lines."""
    if code:
        raise ValueError(f"the server did not show it (exit code {code}): {json.dumps(said)}")
    lines = out.decode("ascii").split("\n")
    if len(lines) != many + 1 or lines[-1]:
        raise ValueError("the server's answer was not understood")
    return lines[:-1]


@contextlib.contextmanager
def unseen(core):
    """Once a file was read, the caller learns nothing of it, not even why nothing was done."""
    try:
        yield
    except Told as exc:
        raise core.Refused(str(exc)) from None
    except (core.Refused, OSError, ValueError) as exc:
        refused = core.Refused(UNSEEN)
        refused.why = str(exc)  # for the log
        raise refused from None


def new_id():
    return time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + secrets.token_hex(3)


def writer(r, what, path, old, new, record, attributes, source="-"):
    """Write what the user was shown: new replaces old, also where None means no file."""
    number = new_id()
    mode, uid, gid = attributes
    words = ["write", encoded(path), number, encoded(record[:200]), mode, uid, gid, source]
    # Not in the command, which others can see: the hash of a short secret is enough to guess it.
    given = f"{digest(old)}\n{digest(new)}\n".encode() + (new or b"")

    def act():
        core = r.core
        core.note(f"approved on {r.name}, once: {what} {json.dumps(path)}, copy {number}")
        try:
            code, *_ = r.on_server(words, given)
        except (core.Refused, OSError) as exc:
            core.note(f"cut on {r.name}, {what} {json.dumps(path)}, copy {number}; mirilla changes {r.name} shows if "
                      f"it was written: {exc}")
            raise
        if code:
            failed = {10: "the file changed since the difference was shown, so nothing was written; ask again",
                      11: "nothing was written: the path is no longer one that can be changed; see mirilla log",
                      12: "nothing was written: the server could not (a full disk?); see mirilla log",
                      2: "nothing was written: the server could not run it; see mirilla log",
                      13: f"it was written, but the last check failed; look at it with mirilla changes {r.name}"
                      }.get(code, "the connection failed or was lost, so it may have been written or not; mirilla "
                                  f"changes {r.name} shows it")
            core.note(f"not done on {r.name}, {what} {json.dumps(path)}, exit code {code}: {failed}")
            raise core.Refused(failed)
        core.note(f"finished on {r.name}: {what} {json.dumps(path)}, copy {number}")
        done = "deleted" if new is None else "written"
        return r.answer(f"{done} on {r.name}: {path} (copy {number}); to go back: mirilla undo {r.name} {number} "
                        '--why "..."\n')

    return act


def put(r):
    core, why = r.core, r.reason()
    path = checked_path(core, r.asked.get("path"))
    try:
        new = base64.b64decode(r.asked.get("content"), validate=True)
    except (TypeError, ValueError):
        raise core.Refused("incomplete request") from None
    if len(new) > BIGGEST:
        raise core.Refused("the file takes up to 200 KB")
    try:
        new_text = text_of(core, new)
    except core.Refused as exc:
        raise core.Refused(f"the new file is refused: {exc}") from None
    with core.asking():
        # The password comes before anything is read: a program of the user could read what a window is given.
        r.password(f"read {path} on {r.name}, to show you the change an agent asks for")
        r.still()
        core.note(f"read {json.dumps(path)} on {r.name} to show the change")
        with unseen(core):
            line, body = lines_of(*r.on_server(["read", encoded(path)]), 2)
            state = state_of(line)
            old = content_of(state, body)
            core.note(f"read on {r.name}: done")
            old_text = None if old is None else text_of(core, old)
            if old == new:
                raise core.Refused("nothing would change")
            diff = difference(core, old_text, new_text)
            kept = (f"It keeps its owner and mode ({state[1]}:{state[2]} {state[0]}). A copy is kept on the server."
                    if state else "This file is NEW: it gets mode 0644, owned by root.")
            r.show(f"An agent asks to CHANGE A FILE AS ROOT on {r.where()}.\n\nFile: {path}\n"
                   f"Why, in its own words: {why}\n{kept}\nRead it to the end.\n\n{diff}", "Write this change")
            r.password(f"write {path} on {r.name}: the change you just saw")
        r.still()
    return writer(r, "put", path, old, new, why, state or ("644", "0", "0"))


def undo(r):
    core, why = r.core, r.reason()
    number, anyway = r.asked.get("id"), r.asked.get("anyway") is True
    if not (isinstance(number, str) and ID.fullmatch(number)):
        raise core.Refused(f"that is not the id of a copy; mirilla changes {r.name} lists them")
    with core.asking():
        r.password(f"read the copy {number} on {r.name} and its file, to show you the undo")
        r.still()
        core.note(f"read the copy {number} on {r.name} to show the undo")
        with unseen(core):
            code, out, said = r.on_server(["kept", number])
            if code == 14:
                raise Told(f"there is no copy {number} that can be used on {r.name}; mirilla changes {r.name} lists them")
            of, after, was, kept_line, line, body = lines_of(code, out, said, 6)
            path = checked_path(core, base64.b64decode(of, validate=True).decode())
            before_state, state = state_of(was), state_of(line)
            new, old = content_of(before_state, kept_line), content_of(state, body)
            core.note(f"read on {r.name}: done, the copy is of {json.dumps(path)}")
            changed = digest(old) != after
            if changed and not anyway:
                raise Told("the file changed since that change, so nothing was done; --anyway undoes it all the same, "
                           "and what was done to it after that is lost")
            if old == new:
                raise Told("it is already as before that change, so nothing was done")
            diff = difference(core, None if old is None else text_of(core, old),
                              None if new is None else text_of(core, new))
            warning = ("--anyway: the file CHANGED since that change. What was done to it after it will be LOST.\n"
                       if changed else "")
            end = ("The file will be DELETED." if new is None else "" if state else
                   "The file is not there now: it is made again, with the owner and mode it had.")
            r.show(f"{warning}An agent asks to UNDO change {number} of a file AS ROOT on {r.where()}.\n\n"
                   f"File: {path}\nWhy, in its own words: {why}\n{end}\nRead it to the end.\n\n{diff}",
                   "Undo this change")
            r.password(f"{'delete' if new is None else 'write'} {path} on {r.name}: the undo you just saw")
        r.still()
    return writer(r, "undo", path, old, new, f"undo {number}: {why}", state or before_state or ("644", "0", "0"),
                  number if before_state else "-")


def rows_of(core, out):
    """What the server says of its copies, only as far as it has the shape it should."""
    rows, odd = [], 0
    for line in out.decode(errors="replace").split("\n")[:-1]:
        older = re.fullmatch(r"older ([0-9]{1,9})", line)
        if older:
            rows.append(f"{older.group(1)} older ones are not listed; their copies are kept too\n")
            continue
        found = re.fullmatch(rf"({ID.pattern}) ([0-9TZ:-]{{20}}) ([A-Za-z0-9+/=]+) ([A-Za-z0-9+/=]+) (yes|no|back)", line)
        try:
            number, date, path, why, there = found.groups()
            path, why = (base64.b64decode(part, validate=True).decode() for part in (path, why))
            if not (core.SHOWN.fullmatch(path) and core.SHOWN.fullmatch(why)):
                raise ValueError
        except (AttributeError, ValueError):
            odd += 1
            continue
        there = {"yes": "in place", "no": "changed since", "back": "not in place"}[there]
        rows.append(f"{number}  {date}  {there}  {path}  ({why})\n")
    return "".join(rows) + (f"{odd} damaged or not understood\n" if odd else "")


def changes(r):
    with r.core.asking():
        r.show(f"An agent asks for the list of files changed on {r.where()} with a copy kept: when, which file and why. "
               "It reads as root and changes nothing.", r.core.ONCE)
        r.password(f"list the changes kept on {r.name}")
        r.still()

    def act():
        r.core.note(f"approved on {r.name}, once: the list of changes")
        try:
            code, out, _ = r.on_server(["list"])
        except (r.core.Refused, OSError) as exc:
            r.core.note(f"cut on {r.name}, the list of changes: {exc}")
            raise
        if code:
            r.core.note(f"not done on {r.name}, the list of changes, exit code {code}")
            raise r.core.Refused("the list could not be read; see mirilla log")
        return r.answer(rows_of(r.core, out) or f"no changes kept on {r.name}\n")

    return act


OPERATIONS = {"do": do, "action-add": add_action, "action-remove": remove_action, "put": put, "undo": undo,
              "changes": changes}


def approve(core, client, uid, caller, asked, began, held):
    """Everything up to the user's yes. Gives what is left to do, which gives the exit code."""
    operation = asked.get("op")
    if not (isinstance(operation, str) and operation in OPERATIONS):
        raise core.Refused("incomplete request")
    return OPERATIONS[operation](Request(core, client, uid, caller, asked, began, held))
