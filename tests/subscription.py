"""Integration test with SQLite and a loopback-only nginx."""
import os
import runpy
from unittest.mock import patch
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.request import urlopen


def check(root, prefix, conn):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        tls_port = sock.getsockname()[1]
    config = root / "nginx.conf"
    config.write_text(f"""pid nginx.pid;
error_log stderr;
events {{}}
http {{
    access_log off;
    client_body_temp_path body; proxy_temp_path proxy; fastcgi_temp_path fastcgi; uwsgi_temp_path uwsgi; scgi_temp_path scgi;
    server {{
        listen 127.0.0.1:{port};
        listen 127.0.0.1:{tls_port} ssl;
        ssl_certificate cert.pem;
        ssl_certificate_key key.pem;
        include sites-available/example.org;
    }}
}}""")
    cmd = ["nginx", "-p", str(root) + "/", "-c", str(config), "-e", "stderr"]
    subprocess.run(cmd + ["-t"], check=True)
    proc = subprocess.Popen(cmd + ["-g", "daemon off;"])
    try:
        for i in range(50):
            try:
                with socket.create_connection(("127.0.0.1", port)):
                    break
            except OSError:
                time.sleep(.05)
        with urlopen(f"http://127.0.0.1:{port}/{prefix}/client?x=1", timeout=3) as r:
            assert r.status == 200 and r.read() == b"vless://test?x=1"
        local = socket.getaddrinfo("127.0.0.1", tls_port, type=socket.SOCK_STREAM)
        with patch("socket.getaddrinfo", return_value=local), patch.dict(
                os.environ, SSL_CERT_FILE=str(root / "cert.pem")):
            verify(conn, "example.org", prefix)
    finally:
        proc.terminate()
        proc.wait(timeout=5)


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    verify = runpy.run_path("assets/subscription.py")["verify"]
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048",
                    "-subj", "/CN=example.org", "-addext", "subjectAltName=DNS:example.org",
                    "-days", "1", "-keyout", "key.pem", "-out", "cert.pem"],
                   cwd=root, check=True, stderr=subprocess.DEVNULL)
    (root / "sites-available").mkdir()
    (root / "snippets").mkdir()
    (root / "snippets/includes.conf").write_text("""
    location = /internal/check { return 200 "dmxlc3M6Ly90ZXN0Cg=="; }
    location /internal/ { proxy_pass https://127.0.0.1:58438; return 200 "vless://test$is_args$args"; }
    location / { return 404; }
""")
    site = root / "sites-available/example.org"
    original = "    server_name example.org;\n    include snippets/includes.conf;\n"
    site.write_text(original)
    db = root / "test.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT)")
    conn.execute("CREATE TABLE clients(enable INTEGER, sub_id TEXT)")
    verify(conn, "example.org", "internal")
    conn.execute("INSERT INTO clients VALUES(1, 'check')")
    conn.executemany("INSERT INTO settings VALUES (?,?)", [
        ("subPath", "/internal/"), ("subPort", "58438"), ("subEnable", "true")])
    # Run the helper's nginx -t against this temporary prefix only.
    wrapper = root / "nginx"
    wrapper.write_text(f'#!/bin/sh\nexec "{shutil.which("nginx")}" -e stderr -p "{root}/" -c "{root}/nginx.conf" "$@"\n')
    wrapper.chmod(0o700)
    env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"])
    for prefix in ("internal", "published", "published", "internal"):
        conn.execute("INSERT OR REPLACE INTO settings VALUES ('subURI',?)",
                     (f"https://example.org/{prefix}/",))
        conn.commit()
        helper = Path("assets/subscription.py")
        command = [sys.executable, helper, "sync", db, root]
        subprocess.run(command, check=True, env=env)
        check(root, prefix, conn)
        assert site.read_text().count("rewrite ") == int(prefix != "internal")
    conn.execute("UPDATE settings SET value='https://example.org/collision/' WHERE key='subURI'")
    conn.commit()
    bad = original + "    location ^~ /collision/ { return 403; }\n"
    site.write_text(bad)
    assert subprocess.run(command, env=env, capture_output=True).returncode != 0
    assert site.read_text() == bad
    site.write_text(original)
    (root / "nginx.conf").write_text("deliberately_invalid;")
    failed = subprocess.run(command, env=env, capture_output=True)
    assert failed.returncode and b"deliberately_invalid" in failed.stderr
    assert site.read_text() == original
    print("OK: conflict refused, nginx failure rolled back")
    print("OK: fresh, restored, repeated, paths reunited")
