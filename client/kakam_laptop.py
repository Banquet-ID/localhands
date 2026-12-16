#!/usr/bin/env python3
"""Helper Kakam untuk memanggil Kakam Laptop Agent lewat Tailscale.

Credential tidak dibaca dari file/chat. Helper memakai surrogate credential
Muse untuk provider custom.kakam-laptop; Muse mengganti surrogate menjadi
API key asli hanya pada request HTTPS ke host MagicDNS yang terdaftar.
"""

import argparse
import json
import os
import pathlib
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request, read_json_response  # noqa: E402

PROVIDER = "custom.kakam-laptop"
CONFIG_PATH = pathlib.Path.home() / "workspace/custom-connectors/custom.kakam-laptop/config.json"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("redirect ditolak; periksa endpoint agent")


def load_host() -> str:
    host = os.environ.get("KAKAM_LAPTOP_HOST", "").strip()
    if not host and CONFIG_PATH.exists():
        host = str(json.loads(CONFIG_PATH.read_text()).get("host", "")).strip()
    if not host or "/" in host or ":" in host or not host.endswith(".ts.net"):
        raise SystemExit(
            "Host MagicDNS belum dikonfigurasi. Isi KAKAM_LAPTOP_HOST atau "
            f"{CONFIG_PATH} dengan host seperti laptop.tailnet.ts.net"
        )
    return host


def opener() -> urllib.request.OpenerDirector:
    proxy = os.environ.get("HTTPS_PROXY", "")
    if not proxy:
        raise SystemExit("HTTPS_PROXY Muse tidak tersedia; jalur Tailscale tidak dapat dipakai")
    tailscale_proxy = proxy.rsplit(":", 1)[0] + ":3130"
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({"https": tailscale_proxy}),
        NoRedirect(),
    )


def request(method: str, path: str, body: bytes | None = None, content_type: str | None = None):
    host = load_host()
    req = urllib.request.Request(f"https://{host}{path}", data=body, method=method)
    if content_type:
        req.add_header("Content-Type", content_type)
    add_surrogate_to_request(req, PROVIDER, allowed_hosts=[host])
    with opener().open(req, timeout=60) as response:
        return response.status, response.headers, response.read()


def print_json(method: str, path: str, payload: dict | None = None):
    body = json.dumps(payload).encode() if payload is not None else None
    status, headers, data = request(method, path, body, "application/json" if body else None)
    print(json.dumps({"status": status, "data": json.loads(data or b"{}")}, ensure_ascii=False, indent=2))


def main() -> int:
    parser = argparse.ArgumentParser(description="Kakam Laptop Agent client")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("health")
    p = sub.add_parser("list"); p.add_argument("path")
    p = sub.add_parser("read"); p.add_argument("path")
    p = sub.add_parser("download"); p.add_argument("path"); p.add_argument("output")
    p = sub.add_parser("upload"); p.add_argument("local"); p.add_argument("path"); p.add_argument("--overwrite", action="store_true")
    p = sub.add_parser("open"); p.add_argument("path")
    sub.add_parser("program-list")
    p = sub.add_parser("program-run"); p.add_argument("program"); p.add_argument("--arg", action="append", default=[]); p.add_argument("--working-directory", default="")
    p = sub.add_parser("program-status"); p.add_argument("id", nargs="?", default="")
    p = sub.add_parser("program-stop"); p.add_argument("id")
    sub.add_parser("browser-status")
    sub.add_parser("browser-connect")
    sub.add_parser("browser-disconnect")
    sub.add_parser("browser-tabs")
    p = sub.add_parser("browser-open"); p.add_argument("url")
    p = sub.add_parser("browser-navigate"); p.add_argument("target_id"); p.add_argument("url")
    p = sub.add_parser("browser-close-tab"); p.add_argument("target_id")
    p = sub.add_parser("browser-click"); p.add_argument("target_id"); p.add_argument("selector")
    p = sub.add_parser("browser-click-text"); p.add_argument("target_id"); p.add_argument("text"); p.add_argument("--exact", action="store_true")
    p = sub.add_parser("browser-snapshot"); p.add_argument("target_id")
    p = sub.add_parser("browser-type"); p.add_argument("target_id"); p.add_argument("selector"); p.add_argument("text"); p.add_argument("--submit", action="store_true")
    p = sub.add_parser("browser-screenshot"); p.add_argument("target_id"); p.add_argument("output")

    args = parser.parse_args()
    q = lambda value: urllib.parse.quote(value, safe="")

    if args.command == "health":
        print_json("GET", "/api/health")
    elif args.command == "list":
        print_json("GET", f"/api/files/list?path={q(args.path)}")
    elif args.command == "read":
        print_json("GET", f"/api/files/read?path={q(args.path)}")
    elif args.command == "download":
        status, headers, data = request("GET", f"/api/files/download?path={q(args.path)}")
        pathlib.Path(args.output).write_bytes(data)
        print(json.dumps({"status": status, "output": args.output, "size": len(data), "sha256": headers.get("X-SHA256")}, indent=2))
    elif args.command == "upload":
        data = pathlib.Path(args.local).read_bytes()
        overwrite = "true" if args.overwrite else "false"
        status, headers, response = request("POST", f"/api/files/upload?path={q(args.path)}&overwrite={overwrite}", data, "application/octet-stream")
        print(json.dumps({"status": status, "data": json.loads(response or b"{}")}, ensure_ascii=False, indent=2))
    elif args.command == "open":
        print_json("POST", "/api/open", {"path": args.path})
    elif args.command == "program-list":
        print_json("GET", "/api/programs")
    elif args.command == "program-run":
        payload = {"program": args.program, "args": args.arg}
        if args.working_directory:
            payload["workingDirectory"] = args.working_directory
        print_json("POST", "/api/programs/run", payload)
    elif args.command == "program-status":
        print_json("GET", f"/api/programs/status?id={q(args.id)}" if args.id else "/api/programs/status")
    elif args.command == "program-stop":
        print_json("POST", "/api/programs/stop", {"id": args.id})
    elif args.command == "browser-status":
        print_json("GET", "/api/browser/status")
    elif args.command == "browser-connect":
        print_json("POST", "/api/browser/connect", {})
    elif args.command == "browser-disconnect":
        print_json("POST", "/api/browser/disconnect", {})
    elif args.command == "browser-tabs":
        print_json("GET", "/api/browser/tabs")
    elif args.command == "browser-open":
        print_json("POST", "/api/browser/open", {"url": args.url})
    elif args.command == "browser-navigate":
        print_json("POST", "/api/browser/navigate", {"targetId": args.target_id, "url": args.url})
    elif args.command == "browser-close-tab":
        print_json("POST", "/api/browser/close-tab", {"targetId": args.target_id})
    elif args.command == "browser-click":
        print_json("POST", "/api/browser/click", {"targetId": args.target_id, "selector": args.selector})
    elif args.command == "browser-click-text":
        print_json("POST", "/api/browser/click-text", {"targetId": args.target_id, "text": args.text, "exact": args.exact})
    elif args.command == "browser-snapshot":
        print_json("GET", f"/api/browser/snapshot?targetId={q(args.target_id)}")
    elif args.command == "browser-type":
        print_json("POST", "/api/browser/type", {"targetId": args.target_id, "selector": args.selector, "text": args.text, "submit": args.submit})
    elif args.command == "browser-screenshot":
        status, headers, data = request("GET", f"/api/browser/screenshot?targetId={q(args.target_id)}")
        pathlib.Path(args.output).write_bytes(data)
        print(json.dumps({"status": status, "output": args.output, "size": len(data)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
