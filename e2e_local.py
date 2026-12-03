"""
End-to-end test with NO mocks inside the gate: the real chain is
  MCP client -> ssh-gate (subprocess) -> mcp-ssh-multi (subprocess) -> SSH/SFTP server (asyncssh, local)
Only Telegram is faked (a tiny local HTTP server speaking the Bot API subset we use).

Run: uv run --python 3.13 --with 'mcp>=1.9,<2' --with httpx --with asyncssh python e2e_local.py
"""
import asyncio
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import asyncssh
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

HERE = Path(__file__).parent
TOKEN, CHAT = "123456:E2E-SECRET-TOKEN", 42
WORK = Path(tempfile.mkdtemp(prefix="gate-e2e-"))


# ---------------- fake Telegram --------------------------------------------------------------
class FakeTelegram:
    def __init__(self):
        self.messages, self.edits, self.docs = [], [], 0
        self.updates: "queue.Queue[dict]" = queue.Queue()
        self.uid = 0
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length", 0)))
                method = self.path.rsplit("/", 1)[-1]
                assert self.path.startswith(f"/bot{TOKEN}/"), self.path
                data = json.loads(body) if "json" in self.headers.get("content-type", "") else {}
                result = {}
                if method == "getMe":
                    result = {"id": 1, "is_bot": True}
                elif method == "sendMessage":
                    data["message_id"] = len(outer.messages) + 100
                    outer.messages.append(data)
                    result = {"message_id": data["message_id"]}
                elif method == "sendDocument":
                    outer.docs += 1
                    result = {"message_id": 1}
                elif method == "editMessageText":
                    outer.edits.append(data)
                    result = True
                elif method == "answerCallbackQuery":
                    result = True
                elif method == "getUpdates":
                    try:
                        result = [outer.updates.get(timeout=min(data.get("timeout", 1), 1))]
                    except queue.Empty:
                        result = []
                out = json.dumps({"ok": True, "result": result}).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    async def tap(self, action: str, n: int):
        """Wait for the n-th approval message, then press its Approve ('a') / Reject ('r') button."""
        for _ in range(1500):
            if len(self.messages) >= n:
                break
            await asyncio.sleep(0.02)
        else:
            raise AssertionError(f"no approval message #{n} arrived")
        m = self.messages[n - 1]
        btn = m["reply_markup"]["inline_keyboard"][0][0 if action == "a" else 1]
        self.uid += 1
        self.updates.put({"update_id": self.uid, "callback_query": {
            "id": str(self.uid), "data": btn["callback_data"], "from": {"id": CHAT, "username": "operator"},
            "message": {"message_id": m["message_id"], "chat": {"id": CHAT}}}})
        return m["text"]


# ---------------- real SSH server (exec + sftp on the local machine) --------------------------
class Srv(asyncssh.SSHServer):
    def password_auth_supported(self): return True
    def validate_password(self, u, p): return (u, p) == ("tester", "pw")


async def handle_process(process):
    proc = await asyncio.create_subprocess_shell(
        process.command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=str(WORK))
    out, err = await proc.communicate()
    process.stdout.write(out.decode())
    process.stderr.write(err.decode())
    process.exit(proc.returncode)


def check(cond, msg):
    print(("  PASS  " if cond else "  FAIL  ") + msg)
    if not cond:
        check.failed = True
check.failed = False


def text_of(res):
    return "\n".join(c.text for c in res.content if c.type == "text")


async def call_with_tap(session, fake, tool, args, action, n):
    task = asyncio.create_task(session.call_tool(tool, args))
    shown = await fake.tap(action, n)
    res = await asyncio.wait_for(task, 60)
    return res, shown


async def main():
    fake = FakeTelegram()
    server = await asyncssh.listen("127.0.0.1", 0, server_factory=Srv, process_factory=handle_process,
                                   sftp_factory=True, server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")])
    port = server.sockets[0].getsockname()[1]
    servers_yaml = WORK / "servers.yaml"
    servers_yaml.write_text(f"servers:\n  local:\n    host: 127.0.0.1\n    port: {port}\n"
                            f"    username: tester\n    password: pw\n    description: e2e\n")
    audit = WORK / "audit.jsonl"
    env = {"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_CHAT_ID": str(CHAT), "TELEGRAM_API_BASE": fake.url,
           "SSH_SERVERS_FILE": str(servers_yaml), "GATE_AUDIT_LOG": str(audit), "APPROVAL_TIMEOUT_SEC": "15",
           "UV_OFFLINE": "1"}
    params = StdioServerParameters(command="uv", args=["run", "--python", "3.13", str(HERE / "ssh_gate.py")], env=env)

    print("== starting ssh-gate (spawns the real mcp-ssh-multi)")
    errlog = open(WORK / "gate-stderr.log", "w")
    async with stdio_client(params, errlog=errlog) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()

            print("== what the agent can see")
            names = sorted(t.name for t in (await s.list_tools()).tools)
            print("   tools:", names)
            check(not any(n.startswith("ssh_") for n in names), "raw child tools (ssh_execute, ...) are NOT exposed")
            check({"run_command", "write_file", "upload_file", "download_file"} <= set(names), "gated tools are exposed")

            print("== reads go straight through (no Telegram)")
            res = await s.call_tool("list_servers", {})
            check(not res.isError and '"local"' in text_of(res), "list_servers works through the real child")
            res = await s.call_tool("run_command", {"server": "local", "command": "ls -a | head -n 3",
                                                    "description": "peek at the working directory"})
            check(not res.isError and json.loads(text_of(res))["exit_code"] == 0, "read-only pipeline executed")
            check(len(fake.messages) == 0, "no approval was requested for reads")

            print("== a state-changing command waits for approval, then really runs")
            marker = WORK / "approved.marker"
            res, shown = await call_with_tap(s, fake, "run_command", {
                "server": "local", "command": f"touch {marker}",
                "description": "create a marker file for the e2e test"}, "a", 1)
            check(not res.isError and marker.exists(), "approved command ran on the SSH server (marker file exists)")
            check(str(marker) in shown and "marker file for the e2e test" in shown, "approval message showed full command + description")

            print("== a rejected command never runs")
            marker2 = WORK / "rejected.marker"
            res, _ = await call_with_tap(s, fake, "run_command", {
                "server": "local", "command": f"touch {marker2}", "description": "this one should be rejected"}, "r", 2)
            check(res.isError and "REJECTED" in text_of(res), "agent is told it was rejected")
            check(not marker2.exists(), "rejected command did NOT run")

            print("== shell tricks cannot smuggle a write past the read-only check")
            marker3 = WORK / "smuggled.marker"
            res, shown = await call_with_tap(s, fake, "run_command", {
                "server": "local", "command": f"ls && touch {marker3}", "description": "chained command attempt"}, "r", 3)
            check(len(fake.messages) == 3 and not marker3.exists(), "chained command was held for approval and not run")

            print("== file write / read / secret-read")
            target = WORK / "motd.txt"
            res, _ = await call_with_tap(s, fake, "write_file", {
                "server": "local", "path": str(target), "content": "hello from the gate\n",
                "description": "write a test banner"}, "a", 4)
            check(not res.isError and target.read_text() == "hello from the gate\n", "approved write_file wrote the file via SFTP")
            res = await s.call_tool("read_file", {"server": "local", "path": str(target)})
            check(not res.isError and "hello from the gate" in text_of(res), "normal read_file is immediate")
            check(len(fake.messages) == 4, "...and asked nothing")
            envfile = WORK / "app.env"
            envfile.write_text("DB_PASSWORD=hunter2\n")
            dotenv = WORK / ".env"
            dotenv.write_text("DB_PASSWORD=hunter2\n")
            res = await s.call_tool("read_file", {"server": "local", "path": str(dotenv)})
            check(res.isError and "description" in text_of(res), "reading .env without a description is refused")
            res, shown = await call_with_tap(s, fake, "read_file", {
                "server": "local", "path": str(dotenv), "description": "need the DB host the app uses"}, "a", 5)
            check(not res.isError and "hunter2" in text_of(res) and ".env" in shown, ".env read ran only after approval")

            print("== long file content is attached in full")
            big = "x" * 2500 + "\n# TAIL-MARKER\n"
            res, shown = await call_with_tap(s, fake, "write_file", {
                "server": "local", "path": str(WORK / "big.txt"), "content": big, "description": "write a large file"}, "a", 6)
            check(fake.docs == 1 and "TAIL-MARKER" not in shown, "full content sent as a document; message only previews")

            print("== no approval = no action (timeout is rejection) -- uses the 15s timeout")
            marker4 = WORK / "timeout.marker"
            t0 = time.monotonic()
            res = await s.call_tool("run_command", {"server": "local", "command": f"touch {marker4}",
                                                    "description": "nobody will answer this"})
            check(res.isError and "TIMEOUT" in text_of(res) and not marker4.exists(), f"timed out after {time.monotonic()-t0:.0f}s, not executed")

            print("== secrets hygiene")
            out = subprocess.run(["pgrep", "-f", "mcp-ssh-multi|ssh-mcp"], capture_output=True, text=True).stdout.split()
            leaks, checked = [], 0
            for pid in out:
                try:
                    environ = Path(f"/proc/{pid}/environ").read_bytes()
                except OSError:
                    continue
                if b"ssh-mcp" not in Path(f"/proc/{pid}/cmdline").read_bytes():
                    continue
                checked += 1
                if TOKEN.encode() in environ:
                    leaks.append(pid)
            check(checked >= 1 and not leaks, f"Telegram token is absent from the child's environment ({checked} child proc checked)")
            log = audit.read_text()
            check(TOKEN not in log and "hunter2" not in log, "audit log contains neither the bot token nor file contents")
            events = [json.loads(line)["event"] for line in log.splitlines()]
            print("   audit events:", events)
            check({"approved", "rejected", "timeout", "executed", "auto_read"} <= set(events), "audit log recorded every outcome")
            check(oct(audit.stat().st_mode & 0o777) == "0o600", "audit log is mode 600")

    await asyncio.sleep(1)
    errlog.flush()
    stderr_txt = (WORK / "gate-stderr.log").read_text()
    check(len(stderr_txt) > 0 and TOKEN not in stderr_txt and "E2E-SECRET" not in stderr_txt,
          f"bot token never appears in the gate's stderr ({len(stderr_txt)} bytes of logs checked)")
    left = subprocess.run(["pgrep", "-f", "ssh-mcp"], capture_output=True, text=True).stdout.split()
    print("== shutdown")
    check(not left, "child process was terminated with the gate")
    server.close()
    print("\nALL PASSED" if not check.failed else "\nFAILURES ABOVE")
    sys.exit(1 if check.failed else 0)


asyncio.run(main())
