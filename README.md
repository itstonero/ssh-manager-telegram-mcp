# ssh-gate

A Telegram approval gate in front of [`mcp-ssh-multi`](https://pypi.org/project/mcp-ssh-multi/).

The agent talks **only** to ssh-gate. `mcp-ssh-multi` runs as a private child process, so there is
no way for the agent to reach it directly. Reads run immediately; everything else must carry a
description of what/why, shows up on your phone with **Approve / Reject** buttons, and runs only if you tap Approve.
No answer within 5 minutes = rejected.

```
agent ──MCP──▶ ssh-gate ──(approved)──▶ mcp-ssh-multi ──SSH──▶ your servers
                  │
                  └──▶ Telegram: "🔐 Run command #k3Jx9a  prod1  Why: restart nginx after config change
                                  systemctl restart nginx          [✅ Approve] [❌ Reject]"
```

## What needs approval

| Action | Policy |
|---|---|
| `list_servers`, `list_dir`, `file_exists`, `process_list` | immediate |
| `read_file`, `tail_log` | immediate, **unless** the path looks secret-bearing (`.env`, `.ssh/`, keys, `/etc/shadow`, `secrets/`, …) → approval |
| `run_command` | immediate only if *provably* read-only (see below); otherwise approval |
| `write_file`, `upload_file`, `download_file` | **always** approval |
| any of the above (except `list_servers`) on a server in `STRICT_SERVERS` | **always** approval, even reads |

`run_command` auto-runs a command only if it contains no `; & < > \` $ ( ) { } \` or newlines, and every
`|`-separated piece starts with an allow-listed program with safe arguments: `ls cat head tail df du free ps grep wc cut tr find stat id whoami pwd uname uptime nproc lscpu lsblk w who last netstat`,
and restricted forms of `systemctl status|is-active|list-*`, `journalctl` (no `--follow/--vacuum/--rotate`), `docker ps|images|logs|top|stats --no-stream`, `ip addr|link|route`,
`ss` (no `-K`), `date`, `hostname`, `dmesg -T`, `crontab -l`, `ufw status`.
`sudo`, `env`, `printenv`, `docker inspect`, `systemctl show` (they can leak secrets), redirects, chaining and everything unknown go to Telegram.
The list lives in `READ_RULES` in `ssh_gate.py`; the tests in `test_ssh_gate.py` pin ~130 allowed/denied examples. Keep it conservative.

Approval messages always show the **full** command (never truncated; over 3000 chars is refused). File writes show a preview,
and anything longer is attached as a document so you can read all of it. Uploads show size + sha256. Non-ASCII commands are flagged.

## Setup (≈5 minutes)

**1. Make a bot.** In Telegram talk to `@BotFather` → `/newbot` → copy the token. Use a *dedicated* bot (see limitations).

**2. Find your chat id.** Send your bot any message, then:
```bash
export TELEGRAM_BOT_TOKEN=123456:ABC...
uv run ssh_gate.py --find-chat-id        # prints TELEGRAM_CHAT_ID=...
```

**3. List your servers** in `~/.ssh-gate/servers.yaml` (this is `mcp-ssh-multi`'s format; `chmod 600` it).
Prefer keys and a non-root user:
```yaml
servers:
  prod1:
    host: 203.0.113.10
    port: 22
    username: deploy
    key_file: ~/.ssh/id_ed25519
    description: "production web"
  dev1:
    host: 10.0.0.21
    username: deploy
    key_file: ~/.ssh/id_ed25519
```

**4. Self-test Telegram** (sends a test approval; tap a button):
```bash
export TELEGRAM_CHAT_ID=... SSH_SERVERS_FILE=~/.ssh-gate/servers.yaml
uv run ssh_gate.py --selftest
```

**5. Register it** with your MCP client. Claude Desktop / `.mcp.json`:
```json
{
  "mcpServers": {
    "ssh-gate": {
      "command": "uv",
      "args": ["run", "--python", "3.13", "/absolute/path/to/ssh_gate.py"],
      "env": {
        "TELEGRAM_BOT_TOKEN": "123456:ABC...",
        "TELEGRAM_CHAT_ID": "123456789",
        "SSH_SERVERS_FILE": "/home/you/.ssh-gate/servers.yaml",
        "STRICT_SERVERS": ""
      }
    }
  }
}
```
Claude Code: `claude mcp add ssh-gate -e TELEGRAM_BOT_TOKEN=... -e TELEGRAM_CHAT_ID=... -e SSH_SERVERS_FILE=... -- uv run --python 3.13 /absolute/path/to/ssh_gate.py`
(check `claude mcp add --help` if your version's flags differ). Use the absolute path to `uv` if your client can't find it.

**6. Close the side doors** (this matters more than anything above):
- Do **not** also register `mcp-ssh-multi` (or any other SSH MCP) directly.
- If the agent has a shell tool, it can run `ssh prod1 ...` itself and skip the gate. Deny `ssh`/`scp`/`sftp`/`rsync` for it
  (e.g. Claude Code permission deny rules), or give it no shell.
- If the agent can read your files, it can read `servers.yaml` and your SSH keys. Run the gate as a different OS user / in a container,
  or keep keys in `ssh-agent` and out of the agent's reach.

## Configuration (environment variables)

| Variable | Default | |
|---|---|---|
| `TELEGRAM_BOT_TOKEN` | required | |
| `TELEGRAM_CHAT_ID` | required | your private chat id (= your user id) |
| `TELEGRAM_ALLOWED_USER_IDS` | = chat id | comma list; **required** if the chat is a group. Taps from anyone else are ignored and logged |
| `SSH_SERVERS_FILE` | required | `mcp-ssh-multi` servers YAML |
| `STRICT_SERVERS` | empty | comma list of servers where even reads need approval (e.g. `prod1,prod2`) |
| `APPROVAL_TIMEOUT_SEC` | 300 | no tap in time = rejected |
| `GATE_AUDIT_LOG` | `~/.ssh-gate/audit.jsonl` | JSONL, mode 600: every auto-read, approval, rejection, timeout, execution. Never contains file contents or the token |
| `GATE_CHILD_CMD` | `uvx --python 3.13 --from mcp-ssh-multi==0.4.0 ssh-mcp` | the backend. **Pinned** on purpose; bump it deliberately. Startup aborts if the backend is missing any tool the gate relies on |
| `TELEGRAM_API_BASE` | `https://api.telegram.org` | for a self-hosted Bot API server / tests |

## Security properties (each one is tested)

- Execution uses the parameters stored server-side for that request. The button carries only a random one-time id, so a tap can't be
  redirected to a different command, replayed, or guessed.
- Only your user id *in your chat* can approve; other taps are ignored and audit-logged.
- Timeout, Telegram outage, agent cancellation, or a too-large request all fail **closed** (nothing runs).
- The Telegram token is not passed to the backend process and does not appear in logs (httpx's URL logging is silenced because the token is in the URL).
- The agent sees only the gate's tools; the backend's raw `ssh_execute` etc. are never exposed.
- HTML in commands/descriptions is escaped, so an agent can't forge a fake-looking approval message.

## Limitations (please read)

- **Not tested against real Telegram.** The Bot API calls follow the documented API and were verified against a local fake in
  `e2e_local.py`. Run `--selftest` first.
- **One running gate per bot.** Telegram allows one `getUpdates` poller per bot; two clients (e.g. Claude Desktop + Claude Code)
  running the gate at the same time with the same bot will conflict. Use one bot per client.
- **You are the control.** On a phone it's easy to tap Approve on autopilot. Read the command. Ask the agent to keep commands small and single-purpose.
- **Approved ≠ safe.** The gate can't know a command is a bad idea, only that you said yes. Use a least-privilege SSH user on servers.
- **The read-only classifier is a conservative allow-list, not a sandbox.** Reads can still return sensitive data that isn't in the
  secret-path patterns (e.g. `ps` shows command lines). Add patterns to `SENSITIVE` for your environment.
- Telegram bot chats are not end-to-end encrypted: commands, paths and file previews pass through Telegram's servers.
- The backend (`mcp-ssh-multi`) is a small third-party project. I read its file/quoting code and tested against it, but didn't audit all of it.
  Its YAML can hold passwords in plain text; use key files.
- If the backend process dies, calls fail until the client restarts the gate.

## Tests

```bash
# 149 unit tests: classifier, approval flow, replay/forgery, timeouts, escaping, token hygiene
uv run --python 3.13 --with 'mcp>=1.9,<2' --with httpx --with pytest pytest -q

# end-to-end: real MCP client → gate → real mcp-ssh-multi → real SSH/SFTP server (local), fake Telegram
uv run --python 3.13 --with 'mcp>=1.9,<2' --with httpx --with asyncssh python e2e_local.py
```
