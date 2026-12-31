# Changelog

## 0.3.0

### Added

- Saved actions: `mirilla action add shop restart-web --why "..." 'systemctl restart web'`, then `mirilla do shop restart-web --why "..."`. Only you save one, and each run asks you. `mirilla actions` lists them.
- `mirilla put` changes a text file on a server after you see the difference, keeping a copy there. `mirilla undo` puts it back, and `mirilla changes` lists what was changed.

### Changed

- `actions`, `action`, `do`, `put`, `changes` and `undo` are words of Mirilla now, so no server can take these names.
- `remove` says that the copies stay on the server; `setup --remove` also takes the saved actions.
- After updating, run `mirilla setup` again from the new folder.

## 0.2.0

### Added

- Commands as root, each approved by you with your password, or for 10 minutes on one server: `setup --admin`, `add --admin`, `mirilla admin` and `mirilla admin-stop`. Off until you prepare it, and never offered by the MCP server.
- Alerts: `mirilla watch` sends a desktop notification when a service fails, a disk fills, a certificate is about to expire or a server stops answering, only when something changes. It can also run a program of yours.
- `mirilla admin-stop --running` also cuts the connection of the commands running now.
- `mirilla log --admin` shows only the commands as root.

### Changed

- `admin-stop` says how many commands are still running, and on which servers.
- `admin`, `admin-stop` and `watch` are words of Mirilla now, so no server can take these names.
- `mirilla log` shows the certificates, the refused commands and the commands as root apart, the last 100 lines of each.
- Every refused request is in the local log, also one that was not valid or for a server that is not registered.
- The approval window shows the host and the port.
- A plain `setup` where `zenity`, `notify-send` or `pkcheck` are gone updates the read-only part and keeps the administrator part as it was.
- `add` refuses to replace a `mirilla-gate` or `mirilla-admin` program that Mirilla did not write, and `remove` leaves it.

### Fixed

- The notification of a command shows its backslashes, and the log says when it could not be shown.
- A caller that leaves while its command runs is logged as that.
- A plain `add` that cannot change root's list after a server moved says that the server did change, and what to run.

## 0.1.0

First version: read-only questions to your Linux servers over SSH, with certificates of five minutes and a limit that lives on the server.

- Basic mode, where nothing runs as root, and full mode with one `sudo` rule. `add --show` prints what will change.
- `status` says first what is wrong; also logs, services, containers, certificates, schedules, deleted files, mounts and pressure.
- Several servers at once, `--json`, an MCP server and a demo in Docker.
- `remove` and `setup --remove` check that nothing is left.
