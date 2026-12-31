# Security

Report a problem in private: **Security → Report a vulnerability** in this repository on GitHub. Please do not open a public issue for it. This is a personal project, so there is no promised response time.

Only the latest version of `main` gets fixes. After an update, run `mirilla setup` and `mirilla add` again.

Mirilla is read-only unless the user approves a change (`--admin`, off by default).

These count as security problems:

- changing anything on a server, or running something outside the fixed list, through the `mirilla` account;
- getting a certificate for another account, or one valid for longer than five minutes;
- running a command as root on a server without the password of the user, except inside the 10 minutes the user approved;
- a command whose windows show something else than what runs, or that runs on another server than the one shown;
- an approved command that leaves no trace in the server's log, or that `admin-stop` does not count;
- what a server answers making your computer run something, or reaching a notification of the alerts with control characters or tags;
- reading the key of the certificate authority, or the administrator key, without being root;
- a question that leaves no trace in the server's log, except where the answer says so;
- a common shape of password or token that the logs show unhidden (use an invented one in the report).

What the [page about trust](docs/trust.md#what-could-go-wrong) lists is known.
