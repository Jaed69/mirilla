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

## What `setup` puts on your computer

A copy of the tool in `/usr/local/lib/mirilla`, the command `/usr/local/bin/mirilla`, the sealed authority in `/etc/mirilla`, and a systemd service that signs certificates. They belong to root, so an agent working as you cannot change what `add` will install later.

## What stops what

| If this happens | This stops it |
| --- | --- |
| An agent is tricked into a harmful command | The server runs only the fixed list, without shell, terminal, tunnels or file transfer |
| Something copies the credentials | They are throwaway keys with certificates that expire in five minutes; the authority's key is sealed |
| The account tries to widen its access | Its program, access line and `sudo` rule belong to root |
| Someone impersonates the server | Its identity is fixed when you add it, over the connection you already trust |
| You doubt what an agent did | Every question is in the server's log (`journalctl -t mirilla-gate`) and every certificate in yours (`mirilla log`) |

## What could go wrong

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

`mirilla remove NAME USER@HOST -i KEY` takes everything out and checks that the account, the group, the folder, the program and the rule are gone. Something with the same name that Mirilla did not make, such as another person's account, stays, and it tells you. An account named `mirilla` whose home is `/var/lib/mirilla` counts as ours. `mirilla setup --remove` does the same on your computer. The records already written in the logs stay.
