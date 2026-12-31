# Mirilla

**Let your AI agent look at your servers, without letting it in.**

A *mirilla* is the peephole in a door: you see who is there, and the door stays shut. With this tool your agent reads the state and the logs of a Linux server, but holds no key and cannot change anything. The limit is on the server, not in a prompt. If you want, the agent can also ask to run a command as root, and [nothing runs until you approve it with your password](#changes-with-your-approval).

```console
$ mirilla shop status
## needs attention
failed service: backup.service
disk /: 93% of its space used
...

$ mirilla shop logs backup --since 2h
2026-01-07T09:58:02+0000 shop-1 backup[812]: login with password=[hidden] refused

$ mirilla shop restart backup
mirilla-gate: not allowed: restart; run help
```

Works with Claude Code, Codex, Cursor, OpenCode and any agent that runs commands or speaks MCP.

> A personal project, shared as it is, with no guaranteed support. No security company has audited it. Before using it on a server that matters, read [what it installs and what could go wrong](docs/trust.md).

## Try it without risk

This needs only Docker. It starts a throwaway server, installs Mirilla in it, asks two questions, gets two refusals, takes everything out and deletes the server. About a minute.

```sh
git clone https://github.com/Jaed69/mirilla.git
python3 mirilla/skills/mirilla/mirilla demo
```

## Install

**1. The skill**, so your agent knows how to use it. Choose one:

```sh
# Claude Code
claude plugin marketplace add Jaed69/mirilla
claude plugin install mirilla@mirilla

# Codex, Cursor, OpenCode and others
npx skills add Jaed69/mirilla -g
```

**2. Your computer**, once. From the folder you cloned:

```sh
python3 mirilla/skills/mirilla/mirilla setup    # asks for your password
```

**3. Each server**, once, with your administrator access. See first what would change; nothing is touched:

```sh
mirilla add shop admin@203.0.113.7 -i KEY --show
mirilla add shop admin@203.0.113.7 -i KEY
mirilla shop status
```

You need, on your computer: Linux with systemd 257 or newer, OpenSSH, Python 3.9 or newer and a TPM 2.0 chip. On the server: Linux with OpenSSH, `logger` and `flock` (from `util-linux`, present in nearly every system). There is no Mac or Windows version yet.

For an agent that prefers MCP, after step 2: `claude mcp add mirilla -- mirilla mcp`, or the command `mirilla mcp` in its settings.

## What it answers

| | |
| --- | --- |
| What is wrong | `status`, `pressure`, `processes`, `mounts` |
| Services | `services`, `service NAME`, `logs NAME`, `schedule` |
| Websites | `web DOMAIN`, `cert DOMAIN` |
| Access and updates | `logins`, `ports`, `updates` |
| Only in full mode | `containers`, `container NAME`, `container-logs NAME`, `usage`, `firewall`, `ssh-config`, `deleted-files` |

Several servers at once: `mirilla web1,web2 status` or `mirilla all updates`. For scripts: `mirilla --json all status`.

**Basic mode** is the default: nothing runs as root for a question. **Full mode** (`add --full`) also answers about Docker, the firewall and the SSH settings, through one `sudo` rule for one program.

## Changes, with your approval

Optional, and off until you prepare it. Without it, Mirilla is read-only; with it, read-only unless you approve a change. It needs `zenity`, `notify-send` and polkit with an agent that asks for passwords, which the usual desktops have.

```sh
python3 mirilla/skills/mirilla/mirilla setup --admin     # once per computer: a new key, only for this
mirilla add shop admin@203.0.113.7 -i KEY --admin --show # what would change; nothing is touched
mirilla add shop admin@203.0.113.7 -i KEY --admin        # once per server, with --full too if you want it
```

An agent then asks like this:

```sh
mirilla admin shop --why "backups fail since Monday" 'systemctl restart backup'
```

1. A window shows the server with its host and port, the reason and the whole command. You pick **Only this command**, **Anything for 10 minutes** or **Deny**.
2. Your system asks for your password, and its text says what you are allowing. Without it nothing runs.

During the 10 minutes each command shows a notification, and `mirilla admin-stop` ends them at once. They are for that server, not for one agent: any program of your user can use them. A command already running goes on: `admin-stop` says how many there are and on which servers, and `mirilla admin-stop --running` also cuts their connection (they may still go on at the server).

The key is sealed like the authority and only a root service opens it, so agents never see it. The list of these servers, with their addresses and host keys, also belongs to root, and an approval is good only for the exact entry you were shown. On the server, the `mirilla-admin` account runs the command through `sudo`, only after writing it in the log (`journalctl -t mirilla-admin`). On your computer `mirilla log` shows the last 100 lines of certificates and, apart, the last 100 of commands, with every refused request; `mirilla log --admin` shows only those. `mirilla mcp` never offers any of this.

### Actions you save

A command you ask for often can have a name. The agent may propose one; only you save it, by reading the exact command in a window and typing your password.

```sh
mirilla action add shop restart-web --why "the web hangs after a deploy" 'systemctl restart web'
mirilla actions                                   # what is saved; agents can read this
mirilla do shop restart-web --why "answers 502"   # asks you every time
mirilla action remove shop restart-web --why "not used any more"
```

A saved command is fixed: nothing is filled in when it runs. Saving it gives no permission: `do` asks every time, never uses the 10 minutes and never starts them. The list belongs to root, in `/etc/mirilla/actions` on your computer; all users of the computer can read it, so put no password in it. Taking a server out takes its actions with it.

### Changing a file, and going back

```console
$ mirilla put shop /etc/nginx/conf.d/shop.conf ./shop.conf --why "raise the upload limit"
written on shop: /etc/nginx/conf.d/shop.conf (copy 20260107-101500-3fa2c1); to go back: mirilla undo shop 20260107-101500-3fa2c1 --why "..."
$ mirilla changes shop                                    # what was changed, and if it is still in place
$ mirilla undo shop 20260107-101500-3fa2c1 --why "it broke the uploads"
```

1. Your system asks for your password, to read the file on the server.
2. A window shows the difference between what is there and what would be there. You write it or deny it.
3. Your system asks for your password again, to write it.

The agent never gets what the file holds: only your window does. A copy of the old file stays on the server, in `/var/backups/mirilla` (root only), and the file keeps its owner and mode. Nothing is written if the file changed after you saw it. `undo` also shows the difference first; if the file changed since, it refuses unless you add `--anyway`.

It is for small text files that only root can move around:

- up to 200 KB, without colours or symbols (a tab is shown as `⇥`), up to 400 lines added and removed at once, and no 20 spaces in a row near them;
- in folders that only root can change, such as those under `/etc`; no links, and no file with a second name;
- not the files of passwords and keys, nor Mirilla's own.

For anything else, use `mirilla admin`.

**Two things go around the approval:** your user being in the `docker` group, which makes any of your programs root on your computer, and administrator keys without a passphrase that an agent can reach.

A later plain `add` on the same address leaves this access as it is; run `add --admin` again to update it. To take only this out of a server, use `remove` and then `add` without `--admin`.

## Alerts

A desktop notification when a service fails, a disk fills, a certificate is about to expire or a server stops answering. Only when something changes.

```sh
mirilla watch on                        # every 15 minutes; --every MINUTES, from 5 to 1440
mirilla watch cert shop example.com     # warn 14 days before it expires; --remove takes it out
mirilla watch                           # on or off, the last check, the open problems
mirilla watch now                       # check at once
mirilla watch hook ~/bin/to-my-phone    # also run your program, with the text on stdin; --remove
mirilla watch off
```

- It only asks: the `needs attention` lines of `status` on every server, and `cert` for the domains you listed. Each question is in both logs, like any other.
- A problem is said once, and once more when it is solved. A figure that moves (93% then 94%) is the same problem. One that hovers around its limit, such as memory or load, can come and go.
- A server that does not answer is a problem only after two checks in a row. Without a network, nothing is said.
- What the desktop or your program did not take is tried again at the next check, only there. Time the computer spends asleep does not count for the timer.
- No program stays running: a systemd timer of your user starts each check, only while you are signed in (`loginctl enable-linger` changes that). With one server, a check took about 0.3 seconds and 18 MB of memory in the test containers. The state, in `~/.local/state/mirilla`, is written only when something changes.
- You need `notify-send`, or a program of your own as `hook`.

## Why not the usual ways?

| | What stops a mistake or a tricked agent |
| --- | --- |
| Giving the agent your SSH key | Nothing: it can do all you can |
| Approving each command by hand | You, every time, if you read them all |
| A read-only SSH tool that uses your key | The tool, on your computer; the server would accept anything |
| Mirilla | The server itself. It costs you a small program and an account there |

If you do not want to install anything on the server, [safe-ssh-mcp](https://github.com/Areso/safe-ssh-mcp) needs nothing there and answers many more questions.

## How it works

It follows what large companies do with Teleport, Vault or their own SSH authority, at a size that needs no extra server.

1. For each question the command makes a throwaway key and asks a local service to sign it.
2. The service returns a certificate valid for five minutes, for the `mirilla` account only. Its own key is sealed to the computer's security chip; only the service, isolated by systemd, opens it.
3. The server trusts that authority for that account alone, and always runs `/usr/local/sbin/mirilla-gate`, whatever was asked. That program answers a fixed list of questions, at most four at a time. Without `logger` or `flock` it answers nothing.

An answer that is not complete says so: a command that failed, took over 30 seconds or wrote over 1 MB is named on stderr, and the exit code is not zero.

## Update and take out

- **Update:** `git pull`, run `setup` again from the folder, then `add` again for each server, with `--full` again if it had it (the mode is what the last `add` said) and with `--admin` again if it had that. A plain `setup` keeps and updates the administrator key and its service; if `zenity`, `notify-send` or `pkcheck` are gone, it updates the read-only part, leaves the administrator part as it was and says so.
- **Out of a server:** `mirilla remove shop admin@203.0.113.7 -i KEY`. It takes out both accounts and checks that nothing is left. The copies of files changed with `put` stay in `/var/backups/mirilla`; delete them yourself if you do not want them. A `/usr/local/sbin/mirilla-gate` or `mirilla-admin` that Mirilla did not write is left, and said; `add` refuses to replace one. This takes out **the access of every computer**.
- **Out of your computer:** `mirilla setup --remove`, after the servers. It also turns the alerts off and takes out the administrator key, its service, the approvals and the saved actions. Your list of servers stays in `~/.config/mirilla`, and what the alerts knew in `~/.local/state/mirilla`.
- **Several computers** can use the same server; each runs its own `setup` and `add`.
- **No TPM chip:** run `sudo MIRILLA_SEAL=host sh mirilla/skills/mirilla/local/setup.sh` instead of `setup` (with `admin` at the end instead of `setup --admin`). It is weaker: whoever copies the whole disk can open the authority.

## When something fails

[SKILL.md](skills/mirilla/SKILL.md#when-it-fails) explains the messages. If `add` says that the server refuses the certificate, look for `AllowUsers` or `AllowGroups` in its SSH settings and add `mirilla` to that list (and `mirilla-admin` if you use `--admin`; `add --admin` warns when it is missing). Mirilla never edits those settings. **Never create an `AllowUsers` list only for this**: it would lock everybody else out.

## Tests

`python3 -m unittest discover -s tests` runs everything in throwaway containers (Docker 28 or newer), with real OpenSSH, systemd, `sudo` and polkit, on Ubuntu 24.04, Ubuntu 26.04 and Debian 13; the server programs also run with the tools of Alpine. The approval windows are stood in for, so their look has no automatic test; nor has the ACL or SELinux label of a changed file. The containers have no TPM chip, so that part has no automatic test either. Red Hat systems and SELinux are not tested.

## Next

- Approving from your phone, with its fingerprint.
- Mac.
- Your own questions for each server.

## Contributing

Reports and small changes are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Report a security problem in private, as [SECURITY.md](SECURITY.md) says.

## License

[MIT](LICENSE)
