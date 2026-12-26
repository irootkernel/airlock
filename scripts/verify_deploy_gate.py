"""Deploy-tier TIDE v1.0 binary conformance & multi-client UDS takeover qualification gate."""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import hashlib
import hmac
import http.client
import json
import os
import shutil
import socket
import stat
import struct
import subprocess
import tempfile
import time
from pathlib import Path


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 3.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def uds_request(
    socket_path: str,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    conn = UnixHTTPConnection(socket_path)
    try:
        req_headers = {"Host": "localhost"}
        if headers:
            req_headers.update(headers)
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, data
    finally:
        conn.close()


def compute_skill_digest(skill_root: Path) -> str:
    entries: list[tuple[str, int, int, bytes]] = []

    def walk(cur: Path, prefix: str) -> None:
        for name in os.listdir(cur):
            full = cur / name
            st = full.lstat()
            rel = f"{prefix}/{name}" if prefix else name
            if stat.S_ISDIR(st.st_mode):
                walk(full, rel)
            elif stat.S_ISREG(st.st_mode):
                if name == ".DS_Store":
                    continue
                raw = full.read_bytes()
                is_exec = 1 if (st.st_mode & 0o111) != 0 else 0
                entries.append((rel, is_exec, len(raw), hashlib.sha256(raw).digest()))
            else:
                raise RuntimeError(f"unsafe entry in skill tree: {rel}")

    walk(skill_root, "")
    entries.sort(key=lambda item: item[0].encode("utf-8"))
    h = hashlib.sha256()
    h.update(b"tide-tree-sha256/v1\x00")
    for rel, is_exec, size, sha in entries:
        rb = rel.encode("utf-8")
        h.update(struct.pack(">Q", len(rb)))
        h.update(rb)
        h.update(bytes([is_exec]))
        h.update(struct.pack(">Q", size))
        h.update(sha)
    return "tide-tree-sha256/v1:" + h.hexdigest()


def mint_stepup_token(key: bytes, claims: dict[str, object]) -> str:
    raw = json.dumps(claims, separators=(",", ":")).encode("utf-8")
    b64_payload = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    sig = hmac.new(
        key, ("airlock.stepup/v1." + b64_payload).encode("ascii"), hashlib.sha256
    ).digest()
    b64_sig = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    return f"v1.{b64_payload}.{b64_sig}"


def verify_tide_conformance(binary: Path, source_root: Path, scratch: Path) -> None:
    locked = scratch / "zero-home"
    locked.mkdir(mode=0o700)
    os.chmod(locked, 0o000)
    try:
        zero_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(locked),
            "ROOT_KERNEL_HOME": str(locked),
            "AIRLOCK_HOME": str(locked / "airlock"),
        }
        # 1. Zero-access version --contract --json & skill digest parity.
        p = subprocess.run(
            [str(binary), "version", "--contract", "--json"],
            cwd="/tmp",
            env=zero_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert p.returncode == 0 and p.stderr == "", p.stderr
        contract = json.loads(p.stdout)
        assert contract["schema"] == "tide.contract/v1"
        assert "herdr-core-sessions/v1" in contract["capabilities"]
        expected_digest = compute_skill_digest(source_root / "skills" / "use-airlock")
        assert contract["paired_skills"][0]["tree_digest"] == expected_digest

        # 2. --contract without --json exits 2 on stderr.
        p_no_json = subprocess.run(
            [str(binary), "version", "--contract"],
            cwd="/tmp",
            env=zero_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_no_json.returncode == 2 and p_no_json.stdout == ""

        # 3. Bare SemVer version --json and help checks.
        p_ver = subprocess.run(
            [str(binary), "version", "--json"],
            cwd="/tmp",
            env=zero_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_ver.returncode == 0 and json.loads(p_ver.stdout) == {
            "name": "airlock",
            "version": "0.1.0",
        }

        for help_args in (["-h"], ["--help"], ["help"], ["help", "version"]):
            ph = subprocess.run(
                [str(binary), *help_args],
                cwd="/tmp",
                env=zero_env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert ph.returncode == 0 and ph.stdout and ph.stderr == ""

        # 4. Unknown flag in --json emits tide.error/v1 INVALID_USAGE on stdout (exit 2).
        p_err = subprocess.run(
            [
                str(binary),
                "version",
                "--contract",
                "--json",
                "--definitely-unknown-flag",
            ],
            cwd="/tmp",
            env=zero_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_err.returncode == 2 and p_err.stderr == ""
        err_obj = json.loads(p_err.stdout)
        assert (
            err_obj["schema"] == "tide.error/v1"
            and err_obj["error"]["code"] == "INVALID_USAGE"
        )
    finally:
        os.chmod(locked, 0o700)

    # 5. Stopped doctor zero-write invariant, config, and global clean checks.
    home = scratch / "tide-home"
    isolated_xdg = scratch / "sx"
    isolated_xdg.mkdir(mode=0o700)
    env = os.environ.copy()
    env["AIRLOCK_HOME"] = str(home)
    env["XDG_STATE_HOME"] = str(isolated_xdg)
    p_doc = subprocess.run(
        [str(binary), "doctor", "--contract", "--json"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_doc.returncode == 0 and not home.exists()
    doc = json.loads(p_doc.stdout)
    assert doc["status"] == "ready" and doc["service_state"] == "stopped"

    cfg_file = home / "config.yaml"
    p_show_absent = subprocess.run(
        [str(binary), "config", "show"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_show_absent.returncode == 0 and str(cfg_file) in p_show_absent.stdout
    assert not home.exists()

    p_init = subprocess.run(
        [str(binary), "config", "init"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_init.returncode == 0 and cfg_file.is_file()
    init_bytes = cfg_file.read_bytes()

    sentinel = init_bytes + b"# deploy-gate-sentinel\n"
    cfg_file.write_bytes(sentinel)

    p_dry = subprocess.run(
        [str(binary), "config", "reset", "--dry-run"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_dry.returncode == 0 and cfg_file.read_bytes() == sentinel

    p_refuse = subprocess.run(
        [str(binary), "config", "reset"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_refuse.returncode == 2 and cfg_file.read_bytes() == sentinel

    p_reset = subprocess.run(
        [str(binary), "config", "reset", "--yes"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_reset.returncode == 0 and cfg_file.read_bytes() == init_bytes


def verify_uds_stress_and_fakehc(
    binary: Path, source_root: Path, scratch: Path
) -> None:
    fakehc_bin = scratch / "fakehc"
    go_env = os.environ.copy()
    go_env.update(GOTOOLCHAIN="local")
    build_hc = subprocess.run(
        [
            "go",
            "build",
            "-trimpath",
            "-o",
            str(fakehc_bin),
            "./tests/integration/fakehc",
        ],
        cwd=source_root,
        env=go_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert build_hc.returncode == 0, build_hc.stderr

    ws_dir = scratch / "ws"
    ws_dir.mkdir(mode=0o700)
    xdg_state = scratch / "s"
    sess_dir = xdg_state / "herdr-core" / "default"
    sess_dir.mkdir(parents=True, mode=0o700)
    state_file = sess_dir / "fakehc-state.json"
    state_file.write_text(
        json.dumps(
            {
                "running": False,
                "core_id": "core_deploy",
                "core_pid": 0,
                "version": "0.1.23",
                "panes": [
                    {
                        "address": "t3",
                        "name": "c-worker-deploy",
                        "state": "live",
                        "created_ms": 1798000000000,
                        "cwd": str(ws_dir),
                        "pid": os.getpid(),
                        "program_started_ms": 1798000000500,
                        "turn": 2,
                        "reported": True,
                        "status": {
                            "state": "blocked",
                            "kind": "permission",
                            "app": "claude",
                            "msg": "deploy gate",
                        },
                        "labels": {
                            "subagent_pane": "1",
                            "aq_context": "aq:aquarium:epic:EPIC-008",
                        },
                        "scrollback": ["ready for approval"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    os.chmod(state_file, 0o600)

    hc_env = os.environ.copy()
    hc_env.pop("FAKE_HC_STATE_DIR", None)
    hc_env.pop("FAKE_HC_STATE_FILE", None)
    hc_env.update(XDG_STATE_HOME=str(xdg_state), HC_SESSION="default")

    home = scratch / "al"
    env = os.environ.copy()
    env.pop("FAKE_HC_STATE_DIR", None)
    env.pop("FAKE_HC_STATE_FILE", None)
    env.update(
        AIRLOCK_HOME=str(home),
        XDG_STATE_HOME=str(xdg_state),
        AIRLOCK_HC_BIN=str(fakehc_bin),
        AQUARIUM_CONTEXT='{"v":1,"refs":["aq:aquarium:epic:EPIC-008"]}',
    )

    sock_path = str(home / "run" / "airlock.sock")
    try:
        hc_start = subprocess.run(
            [str(fakehc_bin), "server", "start", "--json"],
            cwd="/tmp",
            env=hc_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert hc_start.returncode == 0, hc_start.stderr

        started = subprocess.run(
            [str(binary), "daemon", "start", "--json"],
            cwd="/tmp",
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert started.returncode == 0, started.stderr
        # Verify describe & operations manifest counts and single-runtime capability.
        desc_code, desc_raw = uds_request(sock_path, "GET", "/aquarium/v1/describe")
        assert desc_code == 200
        desc_obj = json.loads(desc_raw.decode("utf-8"))
        assert "herdr-core-sessions" in desc_obj["capabilities"]

        ops_code, ops_raw = uds_request(sock_path, "GET", "/aquarium/v1/operations")
        assert ops_code == 200
        ops_obj = json.loads(ops_raw.decode("utf-8"))
        assert len(ops_obj["operations"]) == 13
        assert len(ops_obj["errors"]) == 16

        # Check airlock context --json against live daemon + fakehc.
        ctx_proc = subprocess.run(
            [str(binary), "context", "--json"],
            cwd="/tmp",
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert ctx_proc.returncode == 0, ctx_proc.stderr
        ctx_data = json.loads(ctx_proc.stdout)["data"]
        assert ctx_data["service_state"] == "running"
        assert len(ctx_data["panes"]) == 1
        pane_id = ctx_data["panes"][0]["pane_id"]
        assert pane_id == "core:default:t3"
        pane_gen = ctx_data["panes"][0]["pane_generation"]

        key_bytes = (home / "run" / "stepup.key").read_bytes()
        assert len(key_bytes) == 32

        now_unix = int(time.time())

        def attempt_takeover(idx: int) -> tuple[int, str, str]:
            tok = mint_stepup_token(
                key_bytes,
                {
                    "v": 1,
                    "pane_id": pane_id,
                    "pane_generation": pane_gen,
                    "principal_ref": f"gul-session:deploy_worker_{idx:02d}_123456",
                    "client_session_id": f"cs_deploy_{idx:02d}_abcdef",
                    "origin": "local",
                    "issued_at": now_unix,
                    "expires_at": now_unix + 2,
                    "nonce": f"nonce_deploy_{idx:02d}_0123456789ab",
                },
            )
            payload = json.dumps(
                {
                    "pane_generation": pane_gen,
                    "stepup_token": tok,
                    "force_preempt": False,
                }
            ).encode("utf-8")
            code, raw = uds_request(
                sock_path,
                "POST",
                f"/api/v1/panes/{pane_id}/takeover",
                body=payload,
                headers={"Content-Type": "application/json"},
            )
            lease_id = ""
            if code == 200:
                lease_id = json.loads(raw.decode("utf-8"))["data"]["lease_id"]
            return code, lease_id, tok

        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(attempt_takeover, range(12)))

        winners = [r for r in results if r[0] == 200]
        losers = [r for r in results if r[0] == 409]
        assert len(winners) == 1 and len(losers) == 11, results

        _, win_lease, win_tok = winners[0]
        input_payload = json.dumps(
            {
                "lease_id": win_lease,
                "pane_generation": pane_gen,
                "stepup_token": win_tok,
                "data_b64": base64.b64encode(b"approve\n").decode("ascii"),
            }
        ).encode("utf-8")
        code_in, _ = uds_request(
            sock_path,
            "POST",
            f"/api/v1/panes/{pane_id}/input",
            body=input_payload,
            headers={"Content-Type": "application/json"},
        )
        assert code_in == 200

        # Wait for 2s lease expiry and confirm revocation (403 STEPUP_EXPIRED).
        deadline = time.time() + 4.0
        expired_code = 0
        while time.time() < deadline:
            expired_code, _ = uds_request(
                sock_path,
                "POST",
                f"/api/v1/panes/{pane_id}/input",
                body=input_payload,
                headers={"Content-Type": "application/json"},
            )
            if expired_code == 403:
                break
            time.sleep(0.1)
        assert expired_code == 403
    finally:
        subprocess.run(
            [str(binary), "daemon", "stop", "--json"],
            cwd="/tmp",
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        subprocess.run(
            [str(fakehc_bin), "server", "stop", "--json"],
            cwd="/tmp",
            env=hc_env,
            capture_output=True,
            text=True,
            check=False,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--source-root", default=".")
    args = parser.parse_args(argv)

    binary = Path(args.binary).resolve()
    source_root = Path(args.source_root).resolve()
    assert binary.is_file(), f"airlock binary not found: {binary}"

    tide_cli = (
        None if os.environ.get("AIRLOCK_SKIP_TIDE_CLI") == "1" else shutil.which("tide")
    )
    if tide_cli:
        env = os.environ.copy()
        env["TMPDIR"] = "/tmp"
        proc = subprocess.run(
            [
                tide_cli,
                "check",
                str(binary),
                "--cli",
                "--source-root",
                str(source_root),
            ],
            cwd=source_root,
            env=env,
            check=False,
        )
        if proc.returncode != 0:
            return proc.returncode

    scratch = Path(tempfile.mkdtemp(prefix="al-dep-", dir="/tmp"))
    try:
        verify_tide_conformance(binary, source_root, scratch)
        verify_uds_stress_and_fakehc(binary, source_root, scratch)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    print(f"deploy-gate: PASS ({binary})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
