#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["mcp>=1.9,<2", "httpx>=0.27"]
# ///
"""
ssh-gate: a Telegram approval gate in front of mcp-ssh-multi.

The agent only ever talks to THIS server. mcp-ssh-multi is started privately as a
child process (stdio), so the agent has no way to reach it directly.

  * Reads (listing, reading non-sensitive files, allow-listed read-only commands)
    pass straight through.
  * Everything else (arbitrary commands, writes, uploads, downloads) must carry a
    human-readable `description`, is sent to Telegram with Approve / Reject
    buttons, and runs only after you tap Approve. No answer in time = rejected.

Usage:
  ssh_gate.py                  run the MCP server (stdio)
  ssh_gate.py --find-chat-id   print your Telegram chat/user id (message the bot first)
  ssh_gate.py --selftest       send a test approval to Telegram and wait for your tap
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import secrets
import shlex
import sys
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from html import escape as _esc
from pathlib import Path
from typing import Any, Awaitable, Callable

import httpx

log = logging.getLogger("ssh-gate")

# Every tool of the child we depend on. Startup fails if any is missing, so an
# upgraded child with renamed tools can't silently bypass the gate.
CHILD_TOOLS = {
    "ssh_list_servers", "ssh_execute", "ssh_upload", "ssh_download",
    "ssh_file_exists", "ssh_list_dir", "ssh_read_file", "ssh_write_file",
    "ssh_tail_log", "ssh_process_list",
}

DEFAULT_CHILD_CMD = "uvx --python 3.13 --from mcp-ssh-multi==0.4.0 ssh-mcp"

MAX_COMMAND_LEN = 3000      # a command is NEVER truncated in the approval message
MAX_PATH_LEN = 1000
MAX_DESCRIPTION_LEN = 500
PREVIEW_CHARS = 1000        # file-content preview; longer content is attached in full
MAX_CONTENT_BYTES = 1_000_000


def quiet_http_logs() -> None:
    """httpx logs full request URLs at INFO, and Telegram's URL contains the bot token."""
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)


def esc(s: str) -> str:
    return _esc(s, quote=False)


class GateError(Exception):
    """Raised to the agent as a tool error (denied, not sent, invalid input...)."""


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #

@dataclass
class Config:
    bot_token: str
    chat_id: int
    allowed_user_ids: set[int]
    servers_file: str
    child_cmd: list[str] = field(default_factory=lambda: shlex.split(DEFAULT_CHILD_CMD))
    api_base: str = "https://api.telegram.org"
    timeout_sec: float = 300.0
    poll_timeout: int = 30
    max_pending: int = 5
    strict_servers: set[str] = field(default_factory=set)
    audit_log: Path = Path("~/.ssh-gate/audit.jsonl")

    @classmethod
    def from_env(cls) -> "Config":
        env = os.environ
        missing = [k for k in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID", "SSH_SERVERS_FILE") if not env.get(k)]
        if missing:
            raise SystemExit(f"ssh-gate: missing required environment variable(s): {', '.join(missing)}")
        chat_id = int(env["TELEGRAM_CHAT_ID"])
        allowed = {int(x) for x in env.get("TELEGRAM_ALLOWED_USER_IDS", "").replace(" ", "").split(",") if x}
        if not allowed:
            if chat_id < 0:
                raise SystemExit("ssh-gate: TELEGRAM_CHAT_ID is a group; set TELEGRAM_ALLOWED_USER_IDS explicitly")
            allowed = {chat_id}  # in a private chat the chat id equals the user id
        servers_file = str(Path(env["SSH_SERVERS_FILE"]).expanduser().resolve())
        if not Path(servers_file).is_file():
            raise SystemExit(f"ssh-gate: SSH_SERVERS_FILE not found: {servers_file}")
        return cls(
            bot_token=env["TELEGRAM_BOT_TOKEN"],
            chat_id=chat_id,
            allowed_user_ids=allowed,
            servers_file=servers_file,
            child_cmd=shlex.split(env.get("GATE_CHILD_CMD", DEFAULT_CHILD_CMD)),
            api_base=env.get("TELEGRAM_API_BASE", "https://api.telegram.org").rstrip("/"),
            timeout_sec=float(env.get("APPROVAL_TIMEOUT_SEC", "300")),
            strict_servers={s.strip() for s in env.get("STRICT_SERVERS", "").split(",") if s.strip()},
            audit_log=Path(env.get("GATE_AUDIT_LOG", "~/.ssh-gate/audit.jsonl")),
        )


# --------------------------------------------------------------------------- #
# Read-only classification
# --------------------------------------------------------------------------- #

# Anything that lets a shell run, chain, redirect, substitute or expand something
# unexpected makes a command "not provably read-only" -> goes to Telegram.
_META = re.compile(r"[;&<>`$(){}\\]")
_FOLLOW = re.compile(r"^(-[A-Za-z0-9]*[fF][A-Za-z0-9]*|--follow(=.*)?)$")
_GLOB = re.compile(r"[*?\[]")


def _any(_args: list[str]) -> bool:
    return True


def _reject_args(*patterns: str) -> Callable[[list[str]], bool]:
    rx = [re.compile(p) for p in patterns]
    return lambda args: not any(r.match(a) for a in args for r in rx)


def _first_positional(args: list[str]) -> str | None:
    return next((a for a in args if not a.startswith("-")), None)


def _systemctl(args: list[str]) -> bool:
    ok = {"status", "is-active", "is-enabled", "is-failed", "list-units",
          "list-unit-files", "list-timers", "list-sockets"}
    if any(a.startswith(("--host", "-H", "--machine", "-M")) for a in args):
        return False
    return _first_positional(args) in ok


def _journalctl(args: list[str]) -> bool:
    bad = re.compile(r"^(--(vacuum|rotate|flush|sync|relinquish|smart-relinquish|setup-keys|"
                     r"update-catalog|follow)\b.*|-[A-Za-z0-9]*f[A-Za-z0-9]*)$")
    return not any(bad.match(a) for a in args)


def _docker(args: list[str]) -> bool:
    if not args:
        return False
    sub, rest = args[0], args[1:]
    if sub in {"ps", "images", "version", "info", "top", "port"}:
        return True
    if sub == "logs":
        return not any(_FOLLOW.match(a) for a in rest)
    if sub == "stats":
        return "--no-stream" in rest
    return False  # incl. inspect (leaks env vars), exec, rm, global flags like -H


def _ip(args: list[str]) -> bool:
    if any(a.startswith("-b") or a.startswith("-batch") for a in args):
        return False
    write_words = {"add", "del", "delete", "set", "flush", "change", "replace",
                   "append", "prepend", "save", "restore", "exec"}
    if any(a in write_words for a in args):
        return False
    return _first_positional(args) in {"addr", "address", "a", "link", "l", "route", "r",
                                       "neigh", "neighbor", "n", "rule"}


def _date(args: list[str]) -> bool:
    ok = re.compile(r"^(\+.*|-u|--utc|--universal|-R|--rfc-email|-I.*|--iso-8601.*)$")
    return all(ok.match(a) for a in args)


def _hostname(args: list[str]) -> bool:
    return all(a in {"-f", "-s", "-d", "-i", "-I", "-A", "-a", "-y", "--fqdn", "--short",
                     "--domain", "--ip-address", "--all-ip-addresses"} for a in args)


def _dmesg(args: list[str]) -> bool:
    return all(a in {"-T", "-H", "-x", "--ctime", "--human", "--decode"} for a in args)


def _ufw(args: list[str]) -> bool:
    return args[:1] == ["status"] and (len(args) == 1 or (len(args) == 2 and args[1] in {"verbose", "numbered"}))


READ_RULES: dict[str, Callable[[list[str]], bool]] = {
    # plain readers
    "ls": _any, "cat": _any, "head": _any, "df": _any, "du": _any, "free": _any,
    "uptime": _any, "whoami": _any, "id": _any, "uname": _any, "pwd": _any, "nproc": _any,
    "lscpu": _any, "lsblk": _any, "stat": _any, "wc": _any, "cut": _any, "tr": _any,
    "grep": _any, "w": _any, "who": _any, "last": _any, "netstat": _any, "ps": _any,
    # readers with a few dangerous flags
    "tail": _reject_args(_FOLLOW.pattern),
    "find": _reject_args(r"^-(exec|execdir|ok|okdir|delete|fprint|fprint0|fprintf|fls)$"),
    "ss": _reject_args(r"^-[A-Za-z]*K[A-Za-z]*$", r"^--kill$"),
    "crontab": lambda a: a == ["-l"],
    # restricted
    "systemctl": _systemctl, "journalctl": _journalctl, "docker": _docker, "ip": _ip,
    "date": _date, "hostname": _hostname, "dmesg": _dmesg, "ufw": _ufw,
}

# Reads that would pull secrets into the model's context also need approval.
SENSITIVE = [re.compile(p, re.I) for p in [
    r"/etc/(shadow|gshadow|sudoers)", r"\.ssh/", r"id_(rsa|dsa|ecdsa|ed25519)",
    r"\.(pem|key|p12|pfx|kdbx)\b", r"(^|/)\.env\b", r"\.aws/", r"\.kube/", r"\.docker/config",
    r"\.netrc", r"\.pgpass", r"\.git-credentials", r"\.htpasswd", r"/proc/[^ ]*/environ",
    r"(^|[/_.-])(secret|secrets|credential|credentials|password|passwords|token|tokens)([/_.-]|$)",
    r"wp-config\.php", r"\.npmrc", r"\.pypirc",
]]


def touches_sensitive(*texts: str) -> bool:
    return any(rx.search(t) for t in texts for rx in SENSITIVE)


def is_read_only_command(cmd: str) -> tuple[bool, str]:
    """Return (True, '') only if `cmd` is provably a harmless read; else (False, reason)."""
    if not cmd.strip():
        return False, "empty command"
    if len(cmd) > 2000:
        return False, "command too long to classify"
    if any(ord(c) < 32 and c != "\t" for c in cmd):
        return False, "contains control characters / newlines"
    if _META.search(cmd):
        return False, "contains shell metacharacters (; & < > ` $ ( ) { } \\)"
    segments = cmd.split("|")
    for seg in segments:
        if not seg.strip():
            return False, "empty pipeline segment"
        try:
            argv = shlex.split(seg)
        except ValueError:
            return False, "unparseable quoting"
        if not argv:
            return False, "empty pipeline segment"
        name, args = argv[0], argv[1:]
        if "/" in name:
            return False, f"'{name}' must be a bare command name"
        rule = READ_RULES.get(name)
        if rule is None:
            return False, f"'{name}' is not in the read-only allow-list"
        if any(a.startswith("-") and _GLOB.search(a) for a in args):
            return False, "glob characters inside an option"
        if not rule(args):
            return False, f"these arguments to '{name}' are not allowed in read-only mode"
    return True, ""


# --------------------------------------------------------------------------- #
# Telegram (plain Bot API over httpx; token never appears in errors/logs)
# --------------------------------------------------------------------------- #

class TelegramError(Exception):
    pass


class Telegram:
    def __init__(self, token: str, api_base: str = "https://api.telegram.org",
                 client: httpx.AsyncClient | None = None):
        self._url = f"{api_base}/bot{token}"
        self._client = client or httpx.AsyncClient(timeout=45)

    async def call(self, method: str, payload: dict | None = None, *,
                   files: dict | None = None) -> Any:
        try:
            if files:
                r = await self._client.post(f"{self._url}/{method}", data=payload or {}, files=files)
            else:
                r = await self._client.post(f"{self._url}/{method}", json=payload or {})
            data = r.json()
        except (httpx.HTTPError, ValueError) as e:
            raise TelegramError(f"{method}: {type(e).__name__}") from None  # no URL => no token
        if not data.get("ok"):
            raise TelegramError(f"{method}: {data.get('error_code')} {data.get('description')}")
        return data["result"]

    async def aclose(self) -> None:
        await self._client.aclose()


# --------------------------------------------------------------------------- #
# Gate
# --------------------------------------------------------------------------- #

@dataclass
class Decision:
    status: str                 # approved | rejected | timeout | cancelled
    by: str | None
    rid: str
    text: str
    message_id: int | None


@dataclass
class _Pending:
    rid: str
    text: str
    message_id: int | None
    fut: asyncio.Future


class Gate:
    def __init__(self, cfg: Config, tg: Telegram, child: Any):
        self.cfg, self.tg, self.child = cfg, tg, child
        self.pending: dict[str, _Pending] = {}
        self._offset = 0
        self._audit_path = cfg.audit_log.expanduser()

    # ---- audit ----------------------------------------------------------- #
    def audit(self, **event: Any) -> None:
        try:
            self._audit_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self._audit_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **event}) + "\n")
        except OSError as e:  # never let logging break the gate
            log.warning("audit log write failed: %s", e)

    # ---- telegram poller ------------------------------------------------- #
    async def poll_forever(self) -> None:
        backoff = 1.0
        while True:
            try:
                updates = await self.tg.call("getUpdates", {
                    "offset": self._offset, "timeout": self.cfg.poll_timeout,
                    "allowed_updates": ["callback_query"]})
                backoff = 1.0
                for u in updates:
                    self._offset = max(self._offset, u["update_id"] + 1)
                    try:
                        await self._handle_update(u)
                    except Exception:  # noqa: BLE001
                        log.exception("error handling telegram update")
            except asyncio.CancelledError:
                raise
            except TelegramError as e:
                hint = " (another poller or a webhook is using this bot: use a dedicated bot)" if "409" in str(e) else ""
                log.warning("telegram poll failed: %s%s", e, hint)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 30.0)

    async def _answer(self, cq_id: str, text: str) -> None:
        try:
            await self.tg.call("answerCallbackQuery", {"callback_query_id": cq_id, "text": text})
        except TelegramError as e:
            log.warning("answerCallbackQuery failed: %s", e)

    async def _handle_update(self, u: dict) -> None:
        cq = u.get("callback_query")
        if not cq:
            return
        user = cq.get("from") or {}
        chat_id = ((cq.get("message") or {}).get("chat") or {}).get("id")
        if user.get("id") not in self.cfg.allowed_user_ids or chat_id != self.cfg.chat_id:
            self.audit(event="unauthorised_tap", user_id=user.get("id"), chat_id=chat_id)
            await self._answer(cq["id"], "Not authorised")
            return
        action, _, rid = (cq.get("data") or "").partition(":")
        p = self.pending.pop(rid, None) if action in ("a", "r") else None
        if p is None or p.fut.done():
            await self._answer(cq["id"], "Expired or already handled")
            return
        who = user.get("username") or user.get("first_name") or str(user.get("id"))
        p.fut.set_result(("approved" if action == "a" else "rejected", who))
        await self._answer(cq["id"], "Approved ✅" if action == "a" else "Rejected ❌")

    # ---- approval -------------------------------------------------------- #
    async def _edit(self, message_id: int | None, text: str) -> None:
        if message_id is None:
            return
        try:  # omitting reply_markup removes the buttons
            await self.tg.call("editMessageText", {
                "chat_id": self.cfg.chat_id, "message_id": message_id, "text": text,
                "parse_mode": "HTML", "disable_web_page_preview": True})
        except TelegramError as e:
            log.warning("editMessageText failed: %s", e)

    async def request_approval(self, build_text: Callable[[str], str],
                               attachment: tuple[str, bytes] | None = None) -> Decision:
        if len(self.pending) >= self.cfg.max_pending:
            raise GateError(f"Too many approvals already pending ({self.cfg.max_pending}). "
                            "Wait for the operator to answer them.")
        rid = secrets.token_urlsafe(6)
        text = build_text(rid)
        p = _Pending(rid, text, None, asyncio.get_running_loop().create_future())
        self.pending[rid] = p
        try:
            if attachment:
                name, data = attachment
                await self.tg.call("sendDocument",
                                   {"chat_id": str(self.cfg.chat_id), "caption": f"Full content for #{rid}"},
                                   files={"document": (name, data, "text/plain")})
            msg = await self.tg.call("sendMessage", {
                "chat_id": self.cfg.chat_id, "text": text, "parse_mode": "HTML",
                "disable_web_page_preview": True,
                "reply_markup": {"inline_keyboard": [[
                    {"text": "✅ Approve", "callback_data": f"a:{rid}"},
                    {"text": "❌ Reject", "callback_data": f"r:{rid}"}]]}})
            p.message_id = msg["message_id"]
        except TelegramError as e:
            self.pending.pop(rid, None)
            log.error("could not send approval request: %s", e)
            raise GateError("Could not reach the operator on Telegram, so the action was NOT executed.") from None
        try:
            status, by = await asyncio.wait_for(p.fut, self.cfg.timeout_sec)
        except asyncio.TimeoutError:
            status, by = "timeout", None
        except asyncio.CancelledError:
            asyncio.ensure_future(self._edit(p.message_id, text + "\n\n⚠️ <b>Cancelled by the agent</b> — not executed"))
            raise
        finally:
            self.pending.pop(rid, None)
        line = {"approved": f"✅ <b>Approved</b> by {esc(by or '?')}",
                "rejected": f"❌ <b>Rejected</b> by {esc(by or '?')}",
                "timeout": "⏱ <b>Timed out</b> — not executed"}[status]
        final = f"{text}\n\n{line}"
        await self._edit(p.message_id, final)
        return Decision(status, by, rid, final, p.message_id)

    # ---- child plumbing -------------------------------------------------- #
    async def call_child(self, name: str, args: dict) -> tuple[str, bool]:
        try:
            res = await self.child.call_tool(name, args)
        except Exception as e:  # noqa: BLE001
            log.exception("child call failed")
            raise GateError(f"SSH backend error: {type(e).__name__}") from None
        text = "\n".join(c.text for c in res.content if getattr(c, "type", "") == "text")
        return text, bool(getattr(res, "isError", False))

    @staticmethod
    def _summarise(text: str) -> str:
        try:
            d = json.loads(text)
            if "exit_code" in d:
                return f"exit {d['exit_code']}"
            return "ok" if d.get("success") else "failed"
        except (ValueError, AttributeError, TypeError):
            return "done"

    async def passthrough(self, tool: str, child_tool: str, args: dict, **audit: Any) -> str:
        text, is_err = await self.call_child(child_tool, args)
        self.audit(event="auto_read", tool=tool, error=is_err, **audit)
        if is_err:
            raise GateError(text)
        return text

    async def guarded(self, *, tool: str, server: str, description: str, title: str,
                      details: list[tuple[str, str]], code: str | None, flag: str,
                      child_tool: str, child_args: dict,
                      attachment: tuple[str, bytes] | None = None, **audit: Any) -> str:
        def build(rid: str) -> str:
            parts = [f"🔐 <b>{esc(title)}</b>  <code>#{rid}</code>", f"Server: <b>{esc(server)}</b>",
                     f"Why: <i>{esc(description[:MAX_DESCRIPTION_LEN])}</i>"]
            parts += [f"{esc(k)}: <code>{esc(v)}</code>" for k, v in details]
            if code is not None:
                parts.append(f"<pre>{esc(code)}</pre>")
            if flag:
                parts.append(f"⚑ {esc(flag)}")
            parts.append(f"⏳ Auto-reject in {int(self.cfg.timeout_sec)}s")
            text = "\n".join(parts)
            if len(text) > 4000:
                raise GateError("Request too large to show in full on Telegram; refusing rather than "
                                "showing a truncated version. Split it into smaller steps.")
            return text

        d = await self.request_approval(build, attachment)
        self.audit(event=d.status, tool=tool, server=server, description=description,
                   decided_by=d.by, id=d.rid, **audit)
        if d.status != "approved":
            raise GateError(
                f"{d.status.upper()}: the operator did not approve this action ({d.status}). It was NOT "
                "executed. Do not retry the same action; ask the user how to proceed.")
        t0 = time.monotonic()
        text, is_err = await self.call_child(child_tool, child_args)
        dur = time.monotonic() - t0
        summary = "failed" if is_err else self._summarise(text)
        self.audit(event="executed", tool=tool, server=server, id=d.rid, error=is_err, seconds=round(dur, 2))
        await self._edit(d.message_id, f"{d.text}\n▶ {esc(summary)} ({dur:.1f}s)")
        if is_err:
            raise GateError(text)
        return text

    # ---- policy helpers -------------------------------------------------- #
    def needs_read_approval(self, server: str, *texts: str) -> str:
        """Return a non-empty reason if even a read must be approved."""
        if server in self.cfg.strict_servers:
            return f"'{server}' is a strict server: every action needs approval"
        if touches_sensitive(*texts):
            return "touches a path that commonly holds secrets"
        return ""

    @staticmethod
    def check_server(server: str) -> None:
        if not server or len(server) > 100:
            raise GateError("Invalid server name.")

    @staticmethod
    def check_description(description: str) -> None:
        if len((description or "").strip()) < 8:
            raise GateError("`description` is required: explain in a sentence what you want to do and why.")

    @staticmethod
    def check_path(path: str, what: str = "path") -> None:
        if not path or len(path) > MAX_PATH_LEN:
            raise GateError(f"Invalid {what} (empty or longer than {MAX_PATH_LEN} chars).")


# --------------------------------------------------------------------------- #
# Tool implementations (kept separate from FastMCP registration so they can be tested)
# --------------------------------------------------------------------------- #

async def impl_run_command(g: Gate, server: str, command: str, description: str, timeout: int) -> str:
    g.check_server(server)
    g.check_description(description)
    if not command.strip():
        raise GateError("Empty command.")
    if len(command) > MAX_COMMAND_LEN:
        raise GateError(f"Command longer than {MAX_COMMAND_LEN} chars: refusing rather than showing a "
                        "truncated version to the operator. Upload a script instead.")
    timeout = max(1, min(int(timeout), 600))
    child_args = {"server_name": server, "command": command, "timeout": timeout}
    read_only, why = is_read_only_command(command)
    flag = why
    if read_only:
        flag = g.needs_read_approval(server, command)
        if not flag:
            return await g.passthrough("run_command", "ssh_execute", child_args,
                                       server=server, command=command, description=description)
    if not command.isascii():
        flag += "; contains non-ASCII characters"
    return await g.guarded(
        tool="run_command", server=server, description=description, title="Run command",
        details=[("Timeout", f"{timeout}s")], code=command, flag=flag.strip("; "),
        child_tool="ssh_execute", child_args=child_args, command=command)


async def impl_read(g: Gate, tool: str, child_tool: str, server: str, path: str,
                    description: str, child_args: dict) -> str:
    g.check_server(server)
    g.check_path(path)
    flag = g.needs_read_approval(server, path)
    if not flag:
        return await g.passthrough(tool, child_tool, child_args, server=server, path=path)
    g.check_description(description)
    return await g.guarded(
        tool=tool, server=server, description=description, title=f"Read ({tool})",
        details=[("Path", path)], code=None, flag=flag,
        child_tool=child_tool, child_args=child_args, path=path)


async def impl_write_file(g: Gate, server: str, path: str, content: str, description: str) -> str:
    g.check_server(server)
    g.check_path(path, "remote path")
    g.check_description(description)
    data = content.encode("utf-8")
    if len(data) > MAX_CONTENT_BYTES:
        raise GateError(f"Content larger than {MAX_CONTENT_BYTES} bytes; upload it as a file instead.")
    sha = hashlib.sha256(data).hexdigest()
    preview = content[:PREVIEW_CHARS]
    full = len(content) <= PREVIEW_CHARS
    details = [("Remote path", path), ("Size", f"{len(data)} bytes"), ("sha256", sha[:16] + "…")]
    if not full:
        details.append(("Preview", f"first {PREVIEW_CHARS} chars; FULL content attached as a file above"))
    return await g.guarded(
        tool="write_file", server=server, description=description, title="Write file (overwrites)",
        details=details, code=preview, flag="file writes always need approval",
        child_tool="ssh_write_file",
        child_args={"server_name": server, "remote_path": path, "content": content},
        attachment=None if full else ("content.txt", data),
        path=path, bytes=len(data), sha256=sha)


def _file_info(path: str) -> tuple[str, str]:
    p = Path(path).expanduser()
    if not p.is_file():
        return "missing", ""
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return f"{p.stat().st_size} bytes", h.hexdigest()


async def impl_upload(g: Gate, server: str, local_path: str, remote_path: str, description: str) -> str:
    g.check_server(server)
    g.check_path(local_path, "local path")
    g.check_path(remote_path, "remote path")
    g.check_description(description)
    size, sha = _file_info(local_path)
    if size == "missing":
        raise GateError(f"Local file not found: {local_path}")
    return await g.guarded(
        tool="upload_file", server=server, description=description, title="Upload file (overwrites)",
        details=[("Local", local_path), ("Remote", remote_path), ("Size", size), ("sha256", sha[:16] + "…")],
        code=None, flag="uploads always need approval", child_tool="ssh_upload",
        child_args={"server_name": server, "local_path": local_path, "remote_path": remote_path},
        local_path=local_path, remote_path=remote_path, sha256=sha)


async def impl_download(g: Gate, server: str, remote_path: str, local_path: str, description: str) -> str:
    g.check_server(server)
    g.check_path(remote_path, "remote path")
    g.check_path(local_path, "local path")
    g.check_description(description)
    existing, _ = _file_info(local_path)
    details = [("Remote", remote_path), ("Local", local_path)]
    if existing != "missing":
        details.append(("Local file exists", f"{existing} — will be OVERWRITTEN"))
    return await g.guarded(
        tool="download_file", server=server, description=description, title="Download file",
        details=details, code=None, flag="downloads write to this machine, so they need approval",
        child_tool="ssh_download",
        child_args={"server_name": server, "remote_path": remote_path, "local_path": local_path},
        remote_path=remote_path, local_path=local_path)


# --------------------------------------------------------------------------- #
# MCP server
# --------------------------------------------------------------------------- #

_GATE: Gate | None = None


def gate() -> Gate:
    if _GATE is None:
        raise GateError("ssh-gate is not initialised")
    return _GATE


def build_app():
    from mcp.client.stdio import StdioServerParameters, stdio_client
    from mcp import ClientSession
    from mcp.server.fastmcp import FastMCP

    @asynccontextmanager
    async def lifespan(_server):
        global _GATE
        cfg = Config.from_env()
        # The child gets a scrubbed environment: NO Telegram token.
        passthrough = ("UV_", "XDG_", "LANG", "LC_", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
                       "http_proxy", "https_proxy", "no_proxy", "SSL_CERT", "REQUESTS_CA")
        child_env = {"SSH_SERVERS_FILE": cfg.servers_file,
                     **{k: v for k, v in os.environ.items() if k.startswith(passthrough)}}
        params = StdioServerParameters(command=cfg.child_cmd[0], args=cfg.child_cmd[1:], env=child_env)
        tg = Telegram(cfg.bot_token, cfg.api_base)
        try:
            await tg.call("getMe")
        except TelegramError as e:
            raise SystemExit(f"ssh-gate: cannot talk to Telegram ({e}). Check TELEGRAM_BOT_TOKEN / network.")
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as session:
                await session.initialize()
                have = {t.name for t in (await session.list_tools()).tools}
                if CHILD_TOOLS - have:
                    raise SystemExit(f"ssh-gate: child is missing expected tools {sorted(CHILD_TOOLS - have)}; "
                                     "refusing to start (version mismatch?)")
                _GATE = Gate(cfg, tg, session)
                poller = asyncio.create_task(_GATE.poll_forever())
                log.info("ssh-gate ready (%d allowed user(s))", len(cfg.allowed_user_ids))
                try:
                    yield {}
                finally:
                    poller.cancel()
                    await tg.aclose()
                    _GATE = None

    quiet_http_logs()
    mcp = FastMCP("ssh-gate", lifespan=lifespan, instructions=(
        "SSH access to the operator's servers, gated by human approval on Telegram. Reads run immediately. "
        "Anything that could change state needs the operator's approval: always give a clear `description` "
        "(what and why). If an action is rejected or times out, do NOT retry it; ask the user."))

    @mcp.tool()
    async def list_servers() -> str:
        """List the configured servers and whether they are connected."""
        return await gate().passthrough("list_servers", "ssh_list_servers", {"_placeholder": True})

    @mcp.tool()
    async def run_command(server: str, command: str, description: str, timeout: int = 30) -> str:
        """Run a shell command on a server.

        `description` is REQUIRED: say in a sentence what you are doing and why.
        Simple read-only commands (ls, cat, df, ps, grep, systemctl status, docker ps, ...) run
        immediately. Anything else is sent to the operator on Telegram and only runs if approved.
        Pipes between read-only commands are fine; `;`, `&&`, `>`, `$(...)` make a command
        require approval.
        """
        return await impl_run_command(gate(), server, command, description, timeout)

    @mcp.tool()
    async def read_file(server: str, path: str, max_size: int = 1_000_000, description: str = "") -> str:
        """Read a text file. Runs immediately unless the path looks secret-bearing (.env, .ssh/,
        keys, shadow...), in which case a `description` is required and the operator must approve."""
        return await impl_read(gate(), "read_file", "ssh_read_file", server, path, description,
                               {"server_name": server, "remote_path": path, "max_size": max_size})

    @mcp.tool()
    async def list_dir(server: str, path: str = ".", limit: int = 200, offset: int = 0,
                       description: str = "") -> str:
        """List a directory."""
        return await impl_read(gate(), "list_dir", "ssh_list_dir", server, path, description,
                               {"server_name": server, "remote_path": path, "limit": limit, "offset": offset})

    @mcp.tool()
    async def file_exists(server: str, path: str, description: str = "") -> str:
        """Check whether a file or directory exists."""
        return await impl_read(gate(), "file_exists", "ssh_file_exists", server, path, description,
                               {"server_name": server, "remote_path": path})

    @mcp.tool()
    async def tail_log(server: str, path: str = "/var/log/syslog", lines: int = 50,
                       description: str = "") -> str:
        """Show the last N lines of a log file."""
        return await impl_read(gate(), "tail_log", "ssh_tail_log", server, path, description,
                               {"server_name": server, "log_path": path, "lines": lines})

    @mcp.tool()
    async def process_list(server: str, filter_name: str | None = None) -> str:
        """List running processes, optionally filtered by name."""
        g = gate()
        g.check_server(server)
        flag = g.needs_read_approval(server)
        if flag:
            raise GateError(f"{flag}; use run_command with a description instead.")
        return await g.passthrough("process_list", "ssh_process_list",
                                   {"server_name": server, "filter_name": filter_name}, server=server)

    @mcp.tool()
    async def write_file(server: str, path: str, content: str, description: str) -> str:
        """Create/overwrite a remote file. ALWAYS needs operator approval; `description` is required."""
        return await impl_write_file(gate(), server, path, content, description)

    @mcp.tool()
    async def upload_file(server: str, local_path: str, remote_path: str, description: str) -> str:
        """Upload a local file to a server. ALWAYS needs operator approval; `description` is required."""
        return await impl_upload(gate(), server, local_path, remote_path, description)

    @mcp.tool()
    async def download_file(server: str, remote_path: str, local_path: str, description: str) -> str:
        """Download a remote file to this machine. ALWAYS needs operator approval."""
        return await impl_download(gate(), server, remote_path, local_path, description)

    return mcp


# --------------------------------------------------------------------------- #
# Setup helpers
# --------------------------------------------------------------------------- #

async def _find_chat_id() -> None:
    token = os.environ.get("TELEGRAM_BOT_TOKEN") or sys.exit("Set TELEGRAM_BOT_TOKEN first.")
    tg = Telegram(token, os.environ.get("TELEGRAM_API_BASE", "https://api.telegram.org"))
    print("Send any message to your bot in Telegram now (waiting up to 60s)...", file=sys.stderr)
    deadline = time.monotonic() + 60
    offset = 0
    while time.monotonic() < deadline:
        for u in await tg.call("getUpdates", {"offset": offset, "timeout": 10}):
            offset = u["update_id"] + 1
            m = u.get("message") or {}
            if m:
                print(f"TELEGRAM_CHAT_ID={m['chat']['id']}   (user id: {m['from']['id']}, "
                      f"name: {m['from'].get('first_name')})")
                return
    sys.exit("No message received.")


async def _selftest() -> None:
    cfg = Config.from_env()
    tg = Telegram(cfg.bot_token, cfg.api_base)
    gate_ = Gate(cfg, tg, child=None)
    poller = asyncio.create_task(gate_.poll_forever())
    print("Sending a test approval to Telegram... tap a button.", file=sys.stderr)
    d = await gate_.request_approval(lambda rid: f"🔐 <b>ssh-gate self-test</b>  <code>#{rid}</code>\n"
                                                 "<pre>echo hello</pre>\nTap Approve or Reject.")
    print(f"Result: {d.status} (by {d.by})")
    poller.cancel()
    await tg.aclose()


def main() -> None:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    quiet_http_logs()
    if "--find-chat-id" in sys.argv:
        asyncio.run(_find_chat_id())
    elif "--selftest" in sys.argv:
        asyncio.run(_selftest())
    else:
        app = build_app()
        quiet_http_logs()  # FastMCP configures logging at construction; re-apply
        app.run()  # stdio


if __name__ == "__main__":
    main()
