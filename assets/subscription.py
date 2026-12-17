"""Reconcile a 3x-ui-pro vhost with the installed SQLite settings."""
import base64
import json
import re
import sqlite3
import ssl
import subprocess
import sys
import time
from http.client import HTTPSConnection, HTTPException
from pathlib import Path
from urllib.parse import urlsplit


def route(settings):
    if settings.get("subEnable") != "true":
        raise SystemExit("Subscription service disabled or missing")
    url = urlsplit(settings["subURI"])
    host = url.hostname or ""
    if (url.scheme != "https" or not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host)
            or url.netloc not in (host, host + ":443") or url.query or url.fragment):
        raise SystemExit("Expected a local HTTPS subscription URL on port 443")
    paths = []
    for path in (url.path, settings["subPath"]):
        if not re.fullmatch(r"/[A-Za-z0-9_-]+/?", path):
            raise SystemExit("Unsupported subscription path")
        paths.append(path.strip("/"))
    return host, *paths


def sync(root, host, public, internal, port):
    site = root / "sites-available" / host
    if site.is_symlink() or not site.is_file():
        raise SystemExit("Missing local panel vhost for subURI")
    original = site.read_text()
    if not re.search(r"^\s*server_name\s+" + re.escape(host) + r"\s*;", original, re.M):
        raise SystemExit("Unexpected vhost name")
    marker = "    # BEGIN managed subscription alias\n"
    end = "    # END managed subscription alias\n"
    config = re.sub(re.escape(marker) + r".*?" + re.escape(end), "", original, flags=re.S)
    anchor = re.findall(r"^ +include (?:/etc/nginx/)?snippets/includes\.conf;$", config, re.M)
    snippet = (root / "snippets/includes.conf").read_text()
    if len(anchor) != 1 or f"location /{internal}/ " not in snippet:
        raise SystemExit("Missing internal route. Regenerate nginx with x-ui-patch.sh")
    upstream = snippet.split(f"location /{internal}/ ", 1)[1].split("\n    }", 1)[0]
    if f"proxy_pass https://127.0.0.1:{port};" not in upstream:
        raise SystemExit("Unexpected subscription port. Regenerate nginx with x-ui-patch.sh")
    if public != internal:
        # Keep a matching hand-written alias from an earlier repair.
        if (f"location ^~ /{public}/ {{" in config and
                f"rewrite ^/{public}/(.*)$ /{internal}/$1 last;" in config):
            return
        if f"/{public}/" in config + snippet:
            raise SystemExit("Published path already reserved. Check existing nginx rules")
        block = (marker + f"    location ^~ /{public}/ {{\n"
                 f"        rewrite ^/{public}/(.*)$ /{internal}/$1 last;\n"
                 "    }\n" + end)
        config = config.replace(anchor[0], block + anchor[0])
    if original != config:
        try:
            site.write_text(config)
            subprocess.run(["nginx", "-t"], check=True)
        except BaseException:
            site.write_text(original)
            raise


def client_id(db):
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='clients'").fetchone():
        row = db.execute("SELECT sub_id FROM clients WHERE enable=1 AND sub_id<>'' LIMIT 1").fetchone()
        return row[0] if row else None
    for (raw,) in db.execute("SELECT settings FROM inbounds WHERE enable=1"):
        for client in json.loads(raw).get("clients") or []:
            if client.get("enable") and client.get("subId"):
                return client["subId"]
    return None


def verify(db, host, public):
    client = client_id(db)
    if not client:
        print("SKIP: no enabled client with a subscription ID. Verify after adding one.")
        return
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", client):
        raise SystemExit("Unsupported subscription ID format")
    for attempt in range(5):
        conn = HTTPSConnection(host, timeout=6, context=ssl.create_default_context())
        try:
            conn.request("GET", f"/{public}/{client}", headers={"User-Agent": "curl/8"})
            response = conn.getresponse()
            body = response.read(4 * 1024 * 1024)
            if response.status == 200:
                if b"://" not in body:
                    body = base64.b64decode(b"".join(body.split()) + b"===", altchars=b"-_")
                count = len(re.findall(rb"(?m)^(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic|wireguard)://\S+", body))
                if count:
                    print(f"HTTPS 200, nodes: {count}")
                    return
            reason = f"HTTP {response.status}, no supported nodes"
        except (OSError, HTTPException, ValueError) as exc:
            reason = type(exc).__name__
        finally:
            conn.close()
        if attempt < 4:
            time.sleep(2)
    raise SystemExit("Subscription check failed: " + reason)


if __name__ == "__main__":
    action, database, nginx = sys.argv[1:]
    connection = sqlite3.connect(Path(database).resolve().as_uri() + "?mode=ro", uri=True)
    settings = dict(connection.execute("SELECT key,value FROM settings"))
    hostname, published, target = route(settings)
    if action == "sync":
        sync(Path(nginx), hostname, published, target, settings["subPort"])
    elif action == "verify":
        verify(connection, hostname, published)
    else:
        raise SystemExit("Expected sync or verify")
