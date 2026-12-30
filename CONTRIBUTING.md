# Contributing

Open an issue before a large change. For a new question to the servers, say what problem it answers.

Rules that keep it safe:

- A question only reads. It never prints an environment, a command line or a configuration file, because passwords live there.
- What a client sends is data: check it with `matches` or `name` before using it, and never pass it to `eval` or `sh -c`.
- `skills/mirilla/server/mirilla-gate` is plain `sh` and must work with GNU and BusyBox tools.
- No dependencies beyond Python's standard library and what the README asks for.
- A change to `redact`, the filter for passwords in logs, comes with new lines in its sample log under `tests/`, and must keep hiding everything it hid before.
- Every change in behavior comes with a test that fails without it.

Before sending it:

```sh
python3 -m unittest discover -s tests        # needs Docker 28 or newer
shellcheck -s sh -e SC1091,SC2016 skills/mirilla/server/* skills/mirilla/local/ca-sign skills/mirilla/local/setup.sh skills/mirilla/local/register.sh
```

Never include real server names, addresses or logs.
