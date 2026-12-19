"""Smoke-test the installed wheel and the production image, not the checkout."""

import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import zipfile
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path


def probe(port, alive):
    deadline = time.monotonic() + 45
    for path in ("/health", "/ready", "/.well-known/openid-configuration"):
        url = f"http://127.0.0.1:{port}{path}"
        while True:
            if not alive():
                raise RuntimeError(f"server exited before {path}")
            try:
                with closing(HTTPConnection("127.0.0.1", int(port), timeout=3)) as conn:
                    conn.request("GET", path)
                    with conn.getresponse() as response:
                        if response.status != 200:
                            raise RuntimeError(f"unexpected status for {url}: {response.status}")
                print(f"{url}: 200")
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.5)


def smoke_wheel(wheel, env):
    pattern = re.compile(r"oauth2_server/storage/sql_migrations/V(\d+)__[^/]+\.sql")
    with zipfile.ZipFile(wheel) as archive:
        versions = [int(m[1]) for name in archive.namelist() if (m := pattern.fullmatch(name))]
        if sorted(versions) != list(range(1, 29)):
            raise RuntimeError(f"expected V1..V28 in wheel, found {sorted(versions)}")
    with tempfile.TemporaryDirectory() as tmp:
        python = Path(tmp) / "venv/bin/python"
        subprocess.run(["uv", "venv", "--python", "3.12", "venv"], cwd=tmp, check=True)
        subprocess.run(["uv", "pip", "install", "--python", python, wheel], cwd=tmp, check=True)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        process = subprocess.Popen(
            [python, "-I", "-m", "oauth2_server"],
            cwd=tmp,
            env=dict(env, OAUTH2_HOST="127.0.0.1", OAUTH2_PORT=str(port)),
        )
        try:
            probe(port, lambda: process.poll() is None)
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def docker(*args, env=None):
    return subprocess.check_output(["docker", *args], text=True, env=env, timeout=60).strip()


def smoke_image(image, env):
    if docker("run", "--rm", image, "id", "-u") != "10001":
        raise RuntimeError("unexpected container UID")
    config = json.loads(docker("image", "inspect", image))[0]["Config"]
    for key in ("title", "description", "source", "licenses"):
        if not config["Labels"].get(f"org.opencontainers.image.{key}"):
            raise RuntimeError(f"missing OCI label: {key}")
    kind, *check = config["Healthcheck"]["Test"]
    if kind != "CMD" or not check:
        raise RuntimeError("expected exec-form healthcheck")
    bad = docker("run", "-d", image)
    try:
        code = docker("wait", bad)
        logs = subprocess.check_output(["docker", "logs", bad], stderr=subprocess.STDOUT, text=True)
        if code == "0" or "jwt_secret" not in logs.lower():
            raise RuntimeError("expected startup refusal for missing JWT secret")
    finally:
        docker("rm", "-f", bad)
    cid = docker(
        "run",
        "-d",
        "-p",
        "127.0.0.1::8080",
        "-e",
        "OAUTH2_JWT_SECRET",
        "-e",
        "OAUTH2_DATABASE_URL",
        image,
        env=env,
    )
    try:
        port = docker("port", cid, "8080/tcp").rsplit(":", 1)[1]
        probe(port, lambda: docker("inspect", "-f", "{{.State.Running}}", cid) == "true")
        docker("exec", cid, *check)
    finally:
        docker("rm", "-f", cid)


if __name__ == "__main__":
    image, wheel = sys.argv[1:]
    env = {k: v for k, v in os.environ.items() if not k.startswith("OAUTH2_")}
    env.update(OAUTH2_JWT_SECRET=secrets.token_hex(32), OAUTH2_DATABASE_URL="sqlite+aiosqlite://")
    smoke_wheel(Path(wheel).resolve(), env)
    smoke_image(image, env)
    print("Wheel and container smoke passed")
