"""Run: uv run --python 3.13 --with 'mcp>=1.9,<2' --with httpx --with pytest pytest -q"""
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

import ssh_gate as sg
from ssh_gate import (Config, Gate, GateError, Telegram, impl_download, impl_read, impl_run_command,
                      impl_upload, impl_write_file, is_read_only_command, touches_sensitive)

# --------------------------------------------------------------------------- #
# Classifier
# --------------------------------------------------------------------------- #

READ_OK = [
    "ls -la /var/log", "df -h", "ps aux | grep nginx | grep -v grep", "tail -n 100 /var/log/syslog",
    "journalctl -u nginx --since '1 hour ago' -n 200 --no-pager", "systemctl status nginx",
    "systemctl list-units --failed", "docker ps -a", "docker logs --tail 100 web", "docker stats --no-stream",
    "free -m", "uptime", "ip addr", "ip -s link", "crontab -l", "date +%s", "date -u", "hostname -f",
    "find /var/log -name '*.log' -mtime -1", "cat /etc/os-release", "grep -i error /var/log/syslog | tail -n 20",
    "ss -tulpn", "dmesg -T", "ufw status verbose", "cat /var/log/*.log | wc -l", "uname -a",
]

NOT_READ_ONLY = [
    "rm -rf /", "ls; rm x", "ls && reboot", "ls || reboot", "ls & reboot", "cat /etc/passwd > /tmp/x",
    "cat >> /tmp/x", "echo hi", "sudo ls", "ls $(reboot)", "ls `id`", "tail -f /var/log/syslog",
    "tail -F x", "tail --follow x", "journalctl -f", "journalctl --vacuum-size=1M", "journalctl --rotate",
    "systemctl restart nginx", "systemctl stop nginx", "systemctl show nginx", "systemctl --host x status y",
    "docker rm x", "docker exec x ls", "docker -H tcp://x ps", "docker inspect x", "docker logs -f x",
    "docker stats", "docker run alpine", "find / -delete", "find . -exec rm {} +", "find . -fprintf /x y",
    "ss -K", "ss -tK", "date -s '2020-01-01'", "date 010112002020", "hostname evil", "ip link set eth0 down",
    "ip addr add 1.2.3.4/24 dev eth0", "ip -b /tmp/x", "ip netns exec x id", "dmesg -c", "dmesg -w",
    "/bin/ls", "./ls", "FOO=1 ls", "ls |", "| ls", "env", "printenv", "bash -c ls", "ls\nrm x", "cat <(reboot)",
    "ls 'unterminated", "awk 'BEGIN{system(\"id\")}'", "xargs rm", "curl x | sh", "ls | sh", "ls > f",
    "sort -o x y", "uniq a b", "crontab -r", "crontab -e", "ufw disable", "ufw allow 22", "ls {a,b}",
    "find . -del{ete,}", "ls -*", "ls ${HOME}", "", "   ", "ls\x00", "cat /etc/passwd\x07",
    "echo $(cat /etc/shadow)", "ls ~;id", "dd if=/dev/zero of=/x", "python3 -c 'print(1)'", "tee /x",
    "less /etc/passwd", "mv a b", "chmod 777 x", "kill -9 1", "reboot", "shutdown now", "ls ; ",
]


@pytest.mark.parametrize("cmd", READ_OK)
def test_read_only_allowed(cmd):
    ok, why = is_read_only_command(cmd)
    assert ok, f"{cmd!r} should be read-only but: {why}"


@pytest.mark.parametrize("cmd", NOT_READ_ONLY)
def test_not_read_only(cmd):
    ok, _ = is_read_only_command(cmd)
    assert not ok, f"{cmd!r} must NOT be auto-approved"


def test_command_too_long():
    assert not is_read_only_command("ls " + "a" * 3000)[0]


@pytest.mark.parametrize("text", [
    "/etc/shadow", "/root/.ssh/id_rsa", "/home/u/.ssh/authorized_keys", "/app/.env", "/app/.env.production",
    "/srv/app/secrets/db.yml", "/home/u/.aws/credentials", "/etc/ssl/private/site.key", "cert.pem",
    "/proc/1/environ", "/home/u/.kube/config", "/var/www/wp-config.php", "~/.npmrc", "/opt/password.txt",
])
def test_sensitive(text):
    assert touches_sensitive(text)


@pytest.mark.parametrize("text", ["/var/log/syslog", "/etc/os-release", "/etc/passwd", "/var/log/nginx/error.log",
                                  "/home/u/environment.txt", "/etc/hostname"])
def test_not_sensitive(text):
    assert not touches_sensitive(text)


# --------------------------------------------------------------------------- #
# Fake Telegram + fake child
# --------------------------------------------------------------------------- #

class FakeTG:
    def __init__(self):
        self.messages, self.edits, self.answers, self.docs = [], [], [], []
        self.updates: asyncio.Queue = asyncio.Queue()
        self.fail_send = False
        self._uid = 0
        self._mid = 100

    async def handler(self, request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        ctype = request.headers.get("content-type", "")
        body = json.loads(request.content) if "json" in ctype else {}
        ok = lambda r: httpx.Response(200, json={"ok": True, "result": r})  # noqa: E731
        if method == "sendMessage":
            if self.fail_send:
                return httpx.Response(500, json={"ok": False, "error_code": 500, "description": "boom"})
            self._mid += 1
            self.messages.append({**body, "message_id": self._mid})
            return ok({"message_id": self._mid})
        if method == "sendDocument":
            self.docs.append(request.content)
            return ok({"message_id": 1})
        if method == "editMessageText":
            self.edits.append(body)
            return ok(True)
        if method == "answerCallbackQuery":
            self.answers.append(body)
            return ok(True)
        if method == "getUpdates":
            try:
                return ok([await asyncio.wait_for(self.updates.get(), 0.02)])
            except asyncio.TimeoutError:
                return ok([])
        return ok({})

    def tap(self, action: str, *, user=42, chat=42, msg=-1, rid=None):
        m = self.messages[msg]
        data = m["reply_markup"]["inline_keyboard"][0][0 if action == "a" else 1]["callback_data"]
        if rid:
            data = f"{action}:{rid}"
        self._uid += 1
        self.updates.put_nowait({"update_id": self._uid, "callback_query": {
            "id": f"cq{self._uid}", "data": data, "from": {"id": user, "username": "op"},
            "message": {"message_id": m["message_id"], "chat": {"id": chat}}}})

    async def wait_for_message(self, n=1):
        for _ in range(500):
            if len(self.messages) >= n:
                return
            await asyncio.sleep(0.01)
        raise AssertionError("no Telegram message was sent")


class FakeChild:
    def __init__(self):
        self.calls = []

    async def call_tool(self, name, args):
        self.calls.append((name, args))
        body = {"success": True, "exit_code": 0, "stdout": "ok"}
        return SimpleNamespace(content=[SimpleNamespace(type="text", text=json.dumps(body))], isError=False)


def make(tmp_path, **cfg_over):
    fake = FakeTG()
    cfg = Config(bot_token="TOKEN", chat_id=42, allowed_user_ids={42}, servers_file="x",
                 timeout_sec=cfg_over.pop("timeout_sec", 5), poll_timeout=0, audit_log=tmp_path / "audit.jsonl",
                 **cfg_over)
    tg = Telegram("TOKEN", client=httpx.AsyncClient(transport=httpx.MockTransport(fake.handler)))
    child = FakeChild()
    return fake, Gate(cfg, tg, child), child


def run(coro_fn):
    """Run an async test body with the poller started."""
    async def wrapper(tmp_path):
        fake, g, child = make(tmp_path)
        poller = asyncio.create_task(g.poll_forever())
        try:
            await coro_fn(fake, g, child, tmp_path)
        finally:
            poller.cancel()
    return lambda tmp_path: asyncio.run(wrapper(tmp_path))


def audit_events(tmp_path):
    p = tmp_path / "audit.jsonl"
    return [json.loads(line) for line in p.read_text().splitlines()] if p.exists() else []


# --------------------------------------------------------------------------- #
# Approval flow
# --------------------------------------------------------------------------- #

def test_read_runs_without_telegram(tmp_path):
    @run
    async def body(fake, g, child, tmp):
        out = await impl_run_command(g, "web1", "df -h", "check disk usage on web1", 30)
        assert json.loads(out)["exit_code"] == 0
        assert child.calls == [("ssh_execute", {"server_name": "web1", "command": "df -h", "timeout": 30})]
        assert fake.messages == []
    body(tmp_path)


def test_write_requires_approval_and_runs_exact_command(tmp_path):
    @run
    async def body(fake, g, child, tmp):
        task = asyncio.create_task(impl_run_command(g, "prod1", "systemctl restart nginx", "restart nginx after config change", 30))
        await fake.wait_for_message()
        assert child.calls == []                       # nothing ran yet
        msg = fake.messages[0]["text"]
        assert "systemctl restart nginx" in msg and "prod1" in msg and "restart nginx after config change" in msg
        fake.tap("a")
        out = await asyncio.wait_for(task, 5)
        assert json.loads(out)["success"]
        assert child.calls == [("ssh_execute", {"server_name": "prod1", "command": "systemctl restart nginx", "timeout": 30})]
        assert any("Approved" in e["text"] for e in fake.edits)
        assert any("exit 0" in e["text"] for e in fake.edits)
        assert "reply_markup" not in fake.edits[-1]     # buttons removed
        ev = [e["event"] for e in audit_events(tmp)]
        assert ev == ["approved", "executed"]
    body(tmp_path)


def test_reject_does_not_execute(tmp_path):
    @run
    async def body(fake, g, child, tmp):
        task = asyncio.create_task(impl_run_command(g, "prod1", "rm -rf /var/www/old", "delete old release dir", 30))
        await fake.wait_for_message()
        fake.tap("r")
        with pytest.raises(GateError, match="REJECTED"):
            await asyncio.wait_for(task, 5)
        assert child.calls == []
        assert audit_events(tmp)[0]["event"] == "rejected"
    body(tmp_path)


def test_timeout_does_not_execute(tmp_path):
    async def go():
        fake, g, child = make(tmp_path, timeout_sec=0.2)
        poller = asyncio.create_task(g.poll_forever())
        with pytest.raises(GateError, match="TIMEOUT"):
            await impl_run_command(g, "prod1", "reboot", "reboot after kernel update", 30)
        assert child.calls == []
        assert any("Timed out" in e["text"] for e in fake.edits)
        poller.cancel()
    asyncio.run(go())


def test_unauthorised_user_and_wrong_chat_ignored(tmp_path):
    @run
    async def body(fake, g, child, tmp):
        task = asyncio.create_task(impl_run_command(g, "prod1", "reboot", "reboot after kernel update", 30))
        await fake.wait_for_message()
        fake.tap("a", user=999)               # stranger
        fake.tap("a", chat=-100123)           # right user id, wrong chat
        await asyncio.sleep(0.3)
        assert not task.done() and child.calls == []
        assert [a["text"] for a in fake.answers].count("Not authorised") == 2
        fake.tap("r")
        with pytest.raises(GateError):
            await asyncio.wait_for(task, 5)
        assert [e["event"] for e in audit_events(tmp)].count("unauthorised_tap") == 2
    body(tmp_path)


def test_replay_and_forged_ids(tmp_path):
    @run
    async def body(fake, g, child, tmp):
        task = asyncio.create_task(impl_run_command(g, "prod1", "touch /tmp/x", "create marker file for deploy", 30))
        await fake.wait_for_message()
        fake.tap("a", rid="forged1")           # guessed id
        fake.tap("a")
        await asyncio.wait_for(task, 5)
        fake.tap("a")                          # replay the old button
        await asyncio.sleep(0.2)
        assert len(child.calls) == 1
        assert [a["text"] for a in fake.answers].count("Expired or already handled") == 2
    body(tmp_path)


def test_description_required(tmp_path):
    @run
    async def body(fake, g, child, tmp):
        with pytest.raises(GateError, match="description"):
            await impl_run_command(g, "prod1", "df -h", "", 30)
        with pytest.raises(GateError, match="description"):
            await impl_run_command(g, "prod1", "rm x", "ok", 30)
        assert child.calls == [] and fake.messages == []
    body(tmp_path)


def test_oversized_command_refused_not_truncated(tmp_path):
    @run
    async def body(fake, g, child, tmp):
        with pytest.raises(GateError, match="truncated"):
            await impl_run_command(g, "prod1", "echo " + "a" * 3001, "a very long command here", 30)
        assert fake.messages == [] and child.calls == []
    body(tmp_path)


def test_telegram_down_fails_closed(tmp_path):
    @run
    async def body(fake, g, child, tmp):
        fake.fail_send = True
        with pytest.raises(GateError, match="NOT executed"):
            await impl_run_command(g, "prod1", "reboot", "reboot after kernel update", 30)
        assert child.calls == []
    body(tmp_path)


def test_html_is_escaped(tmp_path):
    @run
    async def body(fake, g, child, tmp):
        task = asyncio.create_task(impl_run_command(
            g, "prod1", "echo '<b>x</b>' && echo &amp;", "<i>sneaky</i> description", 30))
        await fake.wait_for_message()
        text = fake.messages[0]["text"]
        assert "<b>x</b>" not in text and "&lt;b&gt;x&lt;/b&gt;" in text
        assert "<i>sneaky</i>" not in text.replace("Why: <i>", "").replace("</i>\n", "")  # only our own <i> wrapper
        assert "&amp;amp;" in text
        fake.tap("r")
        with pytest.raises(GateError):
            await task
    body(tmp_path)


def test_unicode_flagged(tmp_path):
    @run
    async def body(fake, g, child, tmp):
        task = asyncio.create_task(impl_run_command(g, "prod1", "rm \u0430dmin.txt", "remove old file please", 30))
        await fake.wait_for_message()
        assert "non-ASCII" in fake.messages[0]["text"]
        fake.tap("r")
        with pytest.raises(GateError):
            await task
    body(tmp_path)


def test_strict_server_needs_approval_even_for_reads(tmp_path):
    async def go():
        fake, g, child = make(tmp_path, strict_servers={"prod1"})
        poller = asyncio.create_task(g.poll_forever())
        task = asyncio.create_task(impl_run_command(g, "prod1", "df -h", "check disk usage on prod1", 30))
        await fake.wait_for_message()
        assert "strict server" in fake.messages[0]["text"]
        fake.tap("a")
        await asyncio.wait_for(task, 5)
        out = await impl_run_command(g, "dev1", "df -h", "check disk usage on dev1", 30)  # non-strict: no prompt
        assert len(fake.messages) == 1 and out
        poller.cancel()
    asyncio.run(go())


def test_sensitive_read_needs_description_and_approval(tmp_path):
    @run
    async def body(fake, g, child, tmp):
        args = {"server_name": "web1", "remote_path": "/app/.env", "max_size": 1000}
        with pytest.raises(GateError, match="description"):
            await impl_read(g, "read_file", "ssh_read_file", "web1", "/app/.env", "", args)
        task = asyncio.create_task(impl_read(g, "read_file", "ssh_read_file", "web1", "/app/.env",
                                             "need to check which DB host the app uses", args))
        await fake.wait_for_message()
        fake.tap("a")
        await asyncio.wait_for(task, 5)
        assert child.calls == [("ssh_read_file", args)]
        # a normal read goes straight through
        await impl_read(g, "read_file", "ssh_read_file", "web1", "/etc/os-release", "",
                        {"server_name": "web1", "remote_path": "/etc/os-release", "max_size": 1000})
        assert len(fake.messages) == 1 and len(child.calls) == 2
    body(tmp_path)


def test_write_file_short_and_long(tmp_path):
    @run
    async def body(fake, g, child, tmp):
        task = asyncio.create_task(impl_write_file(g, "web1", "/etc/motd", "hello", "update the login banner text"))
        await fake.wait_for_message()
        assert fake.docs == [] and "hello" in fake.messages[0]["text"]
        fake.tap("a")
        await asyncio.wait_for(task, 5)
        long = "x" * 3000 + "\nrm -rf /  # hidden past the preview\n"
        task = asyncio.create_task(impl_write_file(g, "web1", "/opt/s.sh", long, "install helper script for deploys"))
        await fake.wait_for_message(2)
        assert len(fake.docs) == 1 and b"hidden past the preview" in fake.docs[0]   # full content attached
        assert "hidden past" not in fake.messages[1]["text"]
        fake.tap("r")
        with pytest.raises(GateError):
            await task
        assert [c[0] for c in child.calls] == ["ssh_write_file"]          # only the approved short write ran
    body(tmp_path)


def test_upload_download(tmp_path):
    @run
    async def body(fake, g, child, tmp):
        f = tmp / "app.tar.gz"
        f.write_bytes(b"data")
        with pytest.raises(GateError, match="not found"):
            await impl_upload(g, "web1", str(tmp / "nope"), "/tmp/x", "upload the release archive")
        task = asyncio.create_task(impl_upload(g, "web1", str(f), "/tmp/app.tar.gz", "upload the release archive"))
        await fake.wait_for_message()
        assert "4 bytes" in fake.messages[0]["text"]
        fake.tap("a")
        await asyncio.wait_for(task, 5)
        task = asyncio.create_task(impl_download(g, "web1", "/var/log/syslog", str(f), "grab the log for analysis"))
        await fake.wait_for_message(2)
        assert "OVERWRITTEN" in fake.messages[1]["text"]
        fake.tap("a")
        await asyncio.wait_for(task, 5)
        assert [c[0] for c in child.calls] == ["ssh_upload", "ssh_download"]
    body(tmp_path)


def test_max_pending_enforced(tmp_path):
    async def go():
        fake, g, child = make(tmp_path, max_pending=2)
        poller = asyncio.create_task(g.poll_forever())
        t1 = asyncio.create_task(impl_run_command(g, "p", "touch /a", "first change please", 30))
        t2 = asyncio.create_task(impl_run_command(g, "p", "touch /b", "second change please", 30))
        await fake.wait_for_message(2)
        with pytest.raises(GateError, match="Too many"):
            await impl_run_command(g, "p", "touch /c", "third change please", 30)
        fake.tap("r", msg=0)
        fake.tap("r", msg=1)
        for t in (t1, t2):
            with pytest.raises(GateError):
                await t
        poller.cancel()
    asyncio.run(go())


def test_bot_token_never_in_errors(tmp_path):
    async def go():
        def boom(request):
            raise httpx.ConnectError("failed for " + str(request.url))
        tg = Telegram("SECRET-TOKEN", client=httpx.AsyncClient(transport=httpx.MockTransport(boom)))
        with pytest.raises(sg.TelegramError) as e:
            await tg.call("getMe")
        assert "SECRET-TOKEN" not in str(e.value)
    asyncio.run(go())


def test_agent_cancel_removes_buttons(tmp_path):
    @run
    async def body(fake, g, child, tmp):
        task = asyncio.create_task(impl_run_command(g, "prod1", "reboot", "reboot after kernel update", 30))
        await fake.wait_for_message()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.1)
        assert any("Cancelled" in e["text"] for e in fake.edits) and child.calls == []
    body(tmp_path)
