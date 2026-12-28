# Mirilla

**Let your AI agent look at your servers, without letting it in.**

A *mirilla* is the peephole in a door: you see who is there, and the door stays shut. With this tool your agent reads the state and the logs of a Linux server, but holds no key and cannot change anything. The limit is on the server, not in a prompt.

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

- **Update:** `git pull`, run `setup` again from the folder, then `add` again for each server, with `--full` again if it had it: the mode is what the last `add` said.
- **Out of a server:** `mirilla remove shop admin@203.0.113.7 -i KEY`. It checks that nothing is left. This takes out **the access of every computer**.
- **Out of your computer:** `mirilla setup --remove`, after the servers. Your list of servers stays in `~/.config/mirilla`.
- **Several computers** can use the same server; each runs its own `setup` and `add`.
- **No TPM chip:** run `sudo MIRILLA_SEAL=host sh mirilla/skills/mirilla/local/setup.sh` instead of `setup`. It is weaker: whoever copies the whole disk can open the authority.

## When something fails

[SKILL.md](skills/mirilla/SKILL.md#when-it-fails) explains the messages. If `add` says that the server refuses the certificate, look for `AllowUsers` or `AllowGroups` in its SSH settings and add `mirilla` to that list. **Never create an `AllowUsers` list only for this**: it would lock everybody else out.

## Tests

`python3 -m unittest discover -s tests` runs everything in throwaway containers (Docker 28 or newer), with real OpenSSH, systemd and `sudo`, on Ubuntu 24.04, Ubuntu 26.04 and Debian 13; the server program also runs with the tools of Alpine. The containers have no TPM chip, so that part has no automatic test. Red Hat systems and SELinux are not tested.

## Next

- Actions that you wrote down on the server and that run only when you approve them, apart from the read-only account.
- Mac.
- Your own questions for each server.

## Contributing

Reports and small changes are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Report a security problem in private, as [SECURITY.md](SECURITY.md) says.

## License

[MIT](LICENSE)
