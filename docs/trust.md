# What it installs, why, and what could go wrong

Installing a stranger's program on your server is a risk, and you are right to doubt. This page helps you decide.

## Is it necessary?

To look at a server, no. To be sure the agent can *only* look, yes. Without something on the server, the agent enters with your key, and the only limit is a program on your computer. If that program fails or somebody tricks the agent, the server accepts whatever comes.

## What `add` puts on a server

| What | Why |
| --- | --- |
| The account `mirilla`, without a password | So the agent never uses yours |
| `/usr/local/sbin/mirilla-gate`, a text file of a few hundred lines | The only program that account can run, with the list of questions |
| `/var/lib/mirilla`, with an access line and four lock files | Accepts certificates from your computer, five minutes long, only for that program |
| Basic mode: membership in the group `systemd-journal` | To read the system's log |
| Full mode only: one `sudo` rule, for that program | Docker, the firewall and the SSH settings need root |

It opens no ports and leaves nothing running. Everything belongs to root, so the account cannot change it. `mirilla add NAME USER@HOST --show` prints the exact script without connecting.

`add --admin`, which is off unless you ask for it, adds a second account that **can do anything as root**:

| What | Why |
| --- | --- |
| The account `mirilla-admin`, without a password | Apart from the read-only one, which keeps its limit |
| `/usr/local/sbin/mirilla-admin`, a few lines of `sh` | Writes the command in the server's log, and only then runs it as root |
| `/var/lib/mirilla-admin`, with an access line | Accepts the administrator key of your computer, only for that program |
| `/etc/sudoers.d/mirilla-admin` | Lets that account run any command as root without a password |

`add NAME USER@HOST --admin --show` prints those changes and the whole script.

`put`, `undo` and `changes` install nothing: each sends a short `sh` program ([files.sh](../skills/mirilla/server/files.sh)) as the command you approve. What it leaves is `/var/backups/mirilla`, root only, with a copy of each file as it was before a change. Nothing cleans it, and `remove` leaves it: an old file may hold passwords.

## What `setup` puts on your computer

A copy of the tool in `/usr/local/lib/mirilla`, the command `/usr/local/bin/mirilla`, the sealed authority in `/etc/mirilla`, and a systemd service that signs certificates. They belong to root, so an agent working as you cannot change what `add` will install later.

`watch on`, which is off unless you ask for it, adds a service and a timer of your user in `~/.config/systemd/user`; `watch` keeps what it found in `~/.local/state/mirilla`. These belong to you, not to root: any program of yours can turn the alerts off, or change the program that `watch hook` runs.

`setup --admin` also puts a second sealed key and the list of the servers you may change in `/etc/mirilla`, two more services that systemd starts on demand (one asks you and runs the command, one ends the approvals), and one polkit policy so your system can ask for your password. The actions you save are in `/etc/mirilla/actions`: only root writes them, and everybody on your computer can read them.

## What stops what

| If this happens | This stops it |
| --- | --- |
| An agent is tricked into a harmful command | The server runs only the fixed list, without shell, terminal, tunnels or file transfer |
| Something copies the credentials | They are throwaway keys with certificates that expire in five minutes; the authority's key is sealed |
| The account tries to widen its access | Its program, access line and `sudo` rule belong to root |
| Someone impersonates the server | Its identity is fixed when you add it, over the connection you already trust |
| An agent asks to change something | With `--admin`, nothing runs until you read the whole command in a window and type your password. Without it, nothing can |
| An agent wants to run a saved action | It asks you every time, with the exact command; the 10 minutes do not count |
| A saved action is replaced while you are being asked | Nothing runs |
| An agent wants to change a file | You see the whole difference first. It is written only if the file is still the one you saw, with a copy kept |
| An agent uses `put` to find out what a file holds | Nothing is read before your password, and the answer it gets says nothing of the file |
| `add` changes a server while you are being asked | An approval is good only for the address and host keys you were shown |
| You doubt what an agent did | Every question is in the server's log (`journalctl -t mirilla-gate`) and every certificate in yours (`mirilla log`), where every command asked for stays too, also the refused ones (`mirilla log --admin`) |
| A server writes something hostile where the alerts read it | Its lines are cut, and lose control characters and tags, before they are kept, shown or given to your program |

## What could go wrong

With `--admin`, read-only means *read-only unless you approve a change*:

- **The `docker` group goes around the approval.** If your user is in it, any of your programs is root on your computer and can use the administrator key without asking you. Leave the group, or use Docker without root, before you trust the approval.
- **So do your administrator keys without a passphrase**, if an agent can reach them.
- **The approval protects against an agent that asks for too much, not against malware** in your account: a hostile program could imitate a password window or watch what you type.
- **`put` and `undo` read a file as root before you approve the change**, or you could not judge the difference. That is why they ask for your password twice: once to read, once to write. The read is written in both logs, and so is why a change could not be shown (never the content): a program that can read your system's log learns that much. What the window shows is in your own session, where a hostile program of yours could read it, so look only at files you would open yourself.
- **A wrong change of a file is still a change.** `undo` puts the file back, not what a service did after reading the wrong one.
- **On a server with BusyBox** (Alpine), a changed file keeps its owner and mode, but not an ACL or SELinux label.
- **What you approve runs whole, as root**: read it. Its output is not filtered for passwords, and root on the server can do anything, also clear its log.
- **The 10 minutes are for the server, not for one agent.** Any program of your user can use them; `mirilla admin-stop` ends them, and `--running` also cuts what runs now. Each command inside them shows a notification; if it cannot be shown, the command still runs and `mirilla log` says so.
- **Closing the caller, or `admin-stop --running`, cuts the connection**, not always the command already started on the server. When the answer says it may have run, look before you repeat it.
- **On a server whose `logger` is BusyBox's** (Alpine), a failure to reach the log cannot be noticed, so the command still runs; a missing `logger` does stop it. Installing `util-linux` there avoids this.

Always:

- **The alerts are not a monitor.** They look only while your computer is on and you are signed in, and they believe what the server answers: one that somebody else controls can say that all is well. An answer longer than 1 MB is thrown away and counts as none. Their text can reach your phone through your own program, with the names of your services in it.
- **A flaw in `mirilla-gate`.** In basic mode it would reach what the account can read, which includes the system's log. In full mode it could reach root. This is why basic is the default: use full only where you need it.
- **Private data in logs.** They can hold customer data, and whatever an agent reads reaches its AI provider. Recognisable passwords and tokens are hidden; this is a safety net, not a guarantee. A private key whose first line falls outside the lines asked for is not recognised. A log line that opens a key and never closes it hides the next 120 lines.
- **Text in logs that gives orders to the agent.** The skill tells it to ignore them, and through Mirilla it could only look; its other tools are outside this limit.
- **A bad copy of this project.** `setup` runs as root whatever is in the folder. Look at what changed before running it.
- **Programs running as you.** Any of them can ask the same read-only questions. One that changes your `PATH` or your SSH settings could also interfere while you run `add` with your administrator key.
- **The `docker` group.** If your user is in it, any of your programs is root on your computer and could copy the authority. The copy would still only get the read-only questions.
- **Your administrator keys** are not protected by this. Give them a passphrase, or keep them out of the reach of agents.
- **An open connection** can outlive its certificate until it closes; the five minutes limit new ones. `mirilla remove` cuts the open ones.
- **A new computer or motherboard** loses the authority: run `setup` and `add` again. `setup` keeps one it can no longer open as `/etc/mirilla/ca.cred.old`.

## Leaving

`mirilla remove NAME USER@HOST -i KEY` takes everything out, for both accounts, and checks that the account, the group, the folder, the program and the rule are gone. A file that an approved command left in `/var/lib/mirilla-admin` is reported, never deleted. Something with the same name that Mirilla did not make, such as another person's account, stays, and it tells you. An account named `mirilla` whose home is `/var/lib/mirilla` counts as ours. `mirilla setup --remove` does the same on your computer, and turns the alerts off; your list of servers and the state of the alerts stay in your folder. The records already written in the logs stay.
