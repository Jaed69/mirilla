# mirilla

Lets AI agents look at your servers by name, without holding a key, asking for permission or being able to change anything. Works with any Linux server reachable over SSH, and with any agent that can run a command.

```console
$ mirilla shop status
shop-1: Ubuntu 24.04.5 LTS, 6.8.0-60-generic x86_64
 10:02:11 up 41 days,  2:10,  0 users,  load average: 0.08, 0.05, 0.01
...
## failed services
backup.service loaded failed failed

$ mirilla shop logs backup --since 2h
2026-01-07T09:58:02+0000 shop-1 backup[812]: login with password=[hidden] refused

$ mirilla shop restart backup
mirilla-gate: not allowed: restart; run help
```

The usual alternatives are giving the agent your SSH key, which lets it do anything you can, or approving every command by hand. Here the agent works alone because it can only read, from a fixed list.

This is a personal project, shared as it is, with no guaranteed support. No security company has audited it. Read [Limits](#limits) before using it in production.

## Start

You need, on your computer: Linux with systemd 257 or newer, OpenSSH, Python 3.9 or newer and a TPM 2.0 chip. On the server: Linux with OpenSSH, `sudo`, `logger` and `flock` (the last two come with `util-linux`, present in nearly every system).

```sh
git clone https://github.com/Jaed69/mirilla.git
cd mirilla
./install.sh                                  # link the command and the Claude Code skill
mirilla setup                               # once per computer; asks for your password
mirilla add shop admin@203.0.113.7 -i KEY   # once per server, with your administrator access
mirilla shop help                           # everything a server answers
```

`install.sh` only creates two links, in `~/.local/bin` and `~/.claude/skills`, so keep the folder you cloned. `setup` adds a systemd service on your computer. `add` creates the `mirilla` account on the server, with its program and one `sudo` rule.

- **Other agents:** add this to their instructions, for example in `AGENTS.md`: *To look at a server, read `SKILL.md` in the mirilla folder and use only `mirilla`.*
- **No TPM chip:** run `sudo MIRILLA_SEAL=host sh local/setup.sh` instead of `mirilla setup`. The authority is then sealed to a key on the disk that only root can read. It is weaker: whoever copies the whole disk can open it.
- **Update:** `git pull`, then `setup` again on the computer and `add` again for each server.
- **Several computers** can use the same server; each runs its own `setup` and `add`.
- **Take it out of a server:** `mirilla remove shop admin@203.0.113.7 -i KEY`. This removes **the access of every computer**.
- **Take it out of your computer:** `sudo systemctl disable --now mirilla-ca.socket`, then delete `/etc/systemd/system/mirilla-ca*`, `/etc/mirilla`, `/usr/local/lib/mirilla`, `~/.config/mirilla` and the two links.

## How it works

It follows what large companies do with Teleport, Vault or their own SSH authority, at a size that needs no extra server: short-lived certificates instead of keys, and an account that can only do its job.

1. For each question the command makes a throwaway key and asks a local service to sign it.
2. The service returns a certificate valid for five minutes, for the `mirilla` account only. Its own key is sealed to the computer's security chip; only the service, isolated by systemd, opens it.
3. The server trusts that authority for that account alone, and always runs `/usr/local/sbin/mirilla-gate`, whatever was asked. That program answers a fixed list of questions, at most four at a time. If the server has no `logger` or `flock`, it answers nothing.

An answer that is not complete says so: a command that failed, took over 30 seconds or wrote over 1 MB is named on stderr, and the exit code is not zero.

| Threat | What stops it |
| --- | --- |
| An agent or a program copies the credentials | It can only get throwaway keys and certificates that expire in five minutes; the authority's key is sealed and only the service opens it (see the `docker` group under Limits) |
| An agent is tricked into a harmful command | The server only runs the fixed list, without shell, terminal, tunnels or file transfer |
| The account widens its own access | Its program, access file and `sudo` rule belong to root |
| Someone impersonates the server | Its identity is fixed when you add it, over the connection you already trust |
| Doubts about what an agent did | Every question is logged on the server (`journalctl -t mirilla`) and every certificate here (`mirilla log`) |

## Limits

- Logs can hold customer data, and whatever an agent reads reaches its AI provider. Recognisable passwords and tokens are hidden; this is a safety net, not a guarantee.
- A private key whose first line falls outside the lines asked for is not recognised. A log line that opens a key and never closes it hides the next 120 lines.
- Any program running as your user can ask the same read-only questions.
- If your user is in the `docker` group, any of its programs is root on your computer and could copy the authority. The copy would still only get the read-only questions.
- A certificate is checked when the connection opens, so an open connection can outlive it until it closes.
- An agent able to edit this repository could change what `setup` and `add` install: look at `git status` and `git log` before running them.
- Your own administrator keys are not protected by this. Give them a passphrase or keep them out of the reach of agents.
- Reinstalling the computer or changing its board loses the authority: run `setup` and `add` again. `setup` keeps an authority it can no longer open as `/etc/mirilla/ca.cred.old`.

## When something fails

[SKILL.md](SKILL.md#when-it-fails) explains the messages. If `add` says that the server refuses the certificate, look for `AllowUsers` or `AllowGroups` in its SSH settings and add `mirilla` to that list. **Never create an `AllowUsers` list only for this**: it would lock everybody else out.

## Tests

`python3 -m unittest discover -s tests` runs everything in two throwaway containers (Docker 28 or newer), with real OpenSSH, systemd and `sudo`. `MIRILLA_TEST_SYSTEM=debian:13` changes the system of the server. The tests run on Ubuntu 24.04, Ubuntu 26.04 and Debian 13, and the server program also with the tools of Alpine. Red Hat systems and SELinux are not tested.

## Contributing

Reports and small changes are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Report a security problem in private, as [SECURITY.md](SECURITY.md) says.

## License

[MIT](LICENSE)
