#!/usr/bin/env python3
"""Run optional integration labs on loopback; all child processes are reaped."""

import argparse
import contextlib
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
BODY = b'{"model":"lab-switch","status":"ok"}'


def run(*args, env=None):
    subprocess.run(args, cwd=ROOT, env=dict(os.environ, **(env or {})), check=True, timeout=120)


def port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def executable(name):
    candidates = [ROOT / "bin/lab-venv/bin" / name, ROOT / "bin/lab-node/node_modules/.bin" / name]
    if name == "toxiproxy-server":
        candidates.append(ROOT / "bin/server")
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    found = shutil.which(name)
    if not found:
        raise RuntimeError(f"{name} missing; run make tools-lab")
    return found


@contextlib.contextmanager
def process(args, log, env=None):
    with open(log, "w+", encoding="utf-8") as output:
        child = subprocess.Popen(args, cwd=ROOT, stdout=output, stderr=subprocess.STDOUT,
                                 env=dict(os.environ, **(env or {})))
        try:
            yield child
        except BaseException:
            output.flush()
            output.seek(0)
            print(output.read(), file=sys.stderr)
            raise
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)


def ready(child, check):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise RuntimeError(f"lab process exited with {child.returncode}")
        try:
            if check():
                return
        except OSError:
            pass
        time.sleep(0.05)
    raise RuntimeError("lab startup timed out")


def tcp_ready(address):
    with socket.create_connection(address, timeout=0.2):
        return True


def snmp_ready(address):
    # SNMPv2c GET sysDescr.0, request 1, synthetic community public.
    request = bytes.fromhex("302602010104067075626c6963a019020101020100020100300e300c06082b060102010101000500")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(0.2)
        client.sendto(request, address)
        return bool(client.recv(65535))


def snmpsim(tmp, netem=False):
    endpoint = ("127.0.0.1", port(socket.SOCK_DGRAM))
    args = [executable("snmpsim-command-responder"), "--data-dir", str(ROOT / "tools/fixtures/snmp"),
            "--cache-dir", str(tmp / "cache"), "--agent-udpv4-endpoint", f"{endpoint[0]}:{endpoint[1]}"]
    if os.geteuid() == 0 and not netem:
        raise RuntimeError("run labs as an unprivileged user")
    # netem's root is only the caller mapped into a private user/network namespace.
    # setgroups is prohibited in that namespace, so snmpsim cannot drop groups there.
    env = {"SNMPSIM_ALLOW_ROOT": "true"} if netem else {}
    with process(args, tmp / "snmpsim.log", env=env) as child:
        ready(child, lambda: snmp_ready(endpoint))
        env = {"NETBRIDA_SNMP_SIMULATOR": f"{endpoint[0]}:{endpoint[1]}"}
        run("go", "test", "-race", "-count=1", "./internal/device/switches/snmpports", "-run", "^TestSNMPSimulator$", env=env)
        if netem:
            run("tc", "qdisc", "add", "dev", "lo", "root", "netem", "loss", "100%")
            try:
                run("go", "test", "-race", "-count=1", "./internal/transport/snmpclient", "-run", "^TestNetemCancellation$", env=env)
            finally:
                run("tc", "qdisc", "del", "dev", "lo", "root")
            # Removing the fault must restore communication with the same agent.
            run("go", "test", "-count=1", "./internal/device/switches/snmpports", "-run", "^TestSNMPSimulator$", env=env)


def inspector(tmp):
    cfg = tmp / "config.yaml"
    cfg.write_text("global:\n  user: admin\n  mcp:\n    access: read\ndevices:\n  lab-switch:\n    type: switch\n    family: dlink-dgs1210\n    address: 192.0.2.1\n")
    cfg.chmod(0o600)
    base = [executable("mcp-inspector"), "--cli", "--format", "json", "--method"]
    command = ["--", str(ROOT / "bin/netbrida"), "-c", str(cfg), "mcp"]
    for method, extra in [("tools/list", []), ("tools/call", ["--tool-name", "list_devices"])]:
        result = subprocess.run(base + [method] + extra + command, cwd=ROOT, check=True,
                                capture_output=True, text=True, timeout=45)
        data = json.loads(result.stdout)
        payload = data.get("result")
        if data.get("error") or not isinstance(payload, dict) or payload.get("isError"):
            raise RuntimeError(f"Inspector {method}: {data}")
        if method == "tools/list":
            found = any(tool.get("name") == "switch_diagnose_port" for tool in payload.get("tools", []))
        else:
            found = any(block.get("type") == "text" and
                        any(line.startswith("lab-switch: switch,") for line in block.get("text", "").splitlines())
                        for block in payload.get("content", []))
        if not found:
            raise RuntimeError(f"Inspector {method}: {data}")
        print(f"Inspector {method}: OK")


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *_):
        pass


def api(endpoint, path, data=None, method=None):
    body = None if data is None else json.dumps(data).encode()
    request = urllib.request.Request(f"http://{endpoint}{path}", body,
                                     {"Content-Type": "application/json"}, method=method)
    with urllib.request.urlopen(request, timeout=2) as response:
        content = response.read()
        return json.loads(content) if content else None


def http_probe(endpoint, failure=""):
    run("go", "test", "-race", "-count=1", "./internal/transport/web", "-run", "^TestLabHTTP$",
        env={"NETBRIDA_HTTP_LAB": endpoint, "NETBRIDA_HTTP_FAILURE": failure})


def toxiproxy(tmp):
    admin, listen = port(), port()
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            endpoint = f"127.0.0.1:{admin}"
            proxy = f"127.0.0.1:{listen}"
            with process([executable("toxiproxy-server"), "-host", "127.0.0.1", "-port", str(admin)], tmp / "toxiproxy.log") as child:
                ready(child, lambda: tcp_ready(("127.0.0.1", admin)))
                api(endpoint, "/proxies", {"name": "lab", "listen": proxy,
                    "upstream": f"127.0.0.1:{server.server_port}", "enabled": True})
                http_probe(proxy)
                for name, attributes in [("latency", {"latency": 2000, "jitter": 0}),
                                         ("reset_peer", {"timeout": 0})]:
                    api(endpoint, "/proxies/lab/toxics", {"name": "fault", "type": name,
                        "stream": "downstream", "toxicity": 1, "attributes": attributes})
                    http_probe(proxy, failure="timeout" if name == "latency" else "reset")
                    api(endpoint, "/proxies/lab/toxics/fault", method="DELETE")
                    http_probe(proxy)
        finally:
            server.shutdown()
            worker.join(timeout=5)


def mitmproxy(tmp):
    # Generate a native replay file from an explicitly synthetic, reviewable fixture.
    run(executable("python"), str(ROOT / "tools/http-replay.py"), str(ROOT / "tools/fixtures/http.json"), str(tmp / "replay.mitm"))
    listen = port()
    args = [executable("mitmdump"), "--listen-host", "127.0.0.1", "--listen-port", str(listen),
            "--mode", "reverse:http://127.0.0.1:9", "--server-replay", str(tmp / "replay.mitm"),
            "--set", "server_replay_ignore_host=true", "--set", "server_replay_ignore_port=true",
            "--set", "server_replay_reuse=true", "--set", "server_replay_extra=kill",
            "--set", "connection_strategy=lazy",
            "--set", f"confdir={tmp / 'mitm-config'}"]
    with process(args, tmp / "mitmproxy.log") as child:
        ready(child, lambda: tcp_ready(("127.0.0.1", listen)))
        http_probe(f"127.0.0.1:{listen}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lab", choices=["snmpsim", "inspector", "toxiproxy", "mitmproxy", "netem", "netem-child"])
    args = parser.parse_args()
    if args.lab == "netem":
        # Never change qdiscs in the host namespace, even when invoked with sudo.
        run("unshare", "--user", "--map-root-user", "--net", sys.executable, str(Path(__file__).resolve()), "netem-child",
            env={"NETBRIDA_PARENT_NETNS": os.readlink("/proc/self/ns/net")})
        return
    if args.lab == "netem-child":
        if not os.environ.get("NETBRIDA_PARENT_NETNS") or os.readlink("/proc/self/ns/net") == os.environ["NETBRIDA_PARENT_NETNS"]:
            raise RuntimeError("netem requires an isolated network namespace")
        run("ip", "link", "set", "lo", "up")
    with tempfile.TemporaryDirectory(prefix="netbrida-lab-") as directory:
        tmp = Path(directory)
        if args.lab == "netem-child":
            snmpsim(tmp, netem=True)
        else:
            {"snmpsim": snmpsim, "inspector": inspector, "toxiproxy": toxiproxy, "mitmproxy": mitmproxy}[args.lab](tmp)


if __name__ == "__main__":
    main()
