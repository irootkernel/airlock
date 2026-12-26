"""Black-box CLI, TIDE v1.0 contract, daemon lifecycle, and guardrail E2E checks for airlock."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
LINK_CHECKER = REPO_ROOT / "scripts" / "check_markdown_links.py"
PAIRED_SKILL_DIR = REPO_ROOT / "skills" / "use-airlock"


@pytest.fixture(scope="session")
def airlock_binary(tmp_path_factory: pytest.TempPathFactory) -> Path:
    installed = os.environ.get("AIRLOCK_TEST_INSTALLED_BINARY", "").strip()
    if installed:
        binary = Path(installed)
        assert binary.is_file(), (
            f"AIRLOCK_TEST_INSTALLED_BINARY does not exist: {binary}"
        )
        return binary

    build_dir = tmp_path_factory.mktemp("airlock-bin")
    output_bin = build_dir / "airlock"
    env = os.environ.copy()
    env.update(
        GOTOOLCHAIN="local",
    )
    proc = subprocess.run(
        ["go", "build", "-trimpath", "-o", str(output_bin), "./cmd/airlock"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"go build failed: {proc.stderr}"
    return output_bin


@pytest.fixture
def short_airlock_home() -> Iterator[Path]:
    """Allocate a short (< 103-byte sun_path) temporary AIRLOCK_HOME under /tmp."""
    base = Path(tempfile.mkdtemp(prefix="al-e2e-", dir="/tmp"))
    home = base / "home"
    try:
        yield home
    finally:
        # Ensure any test-local daemon is stopped before directory removal.
        if (home / "run" / "airlock.lock").exists():
            pass
        for root, dirs, files in os.walk(base, topdown=False):
            root_p = Path(root)
            try:
                os.chmod(root_p, 0o700)
            except OSError:
                pass
            for f in files:
                try:
                    (root_p / f).unlink()
                except OSError:
                    pass
            for d in dirs:
                try:
                    (root_p / d).rmdir()
                except OSError:
                    pass
        try:
            base.rmdir()
        except OSError:
            pass


def _compute_tide_tree_sha256_v1(skill_root: Path) -> str:
    entries: list[tuple[str, int, int, bytes]] = []

    def walk(cur: Path, rel_prefix: str) -> None:
        for name in os.listdir(cur):
            full = cur / name
            st = full.lstat()
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            if stat.S_ISDIR(st.st_mode):
                walk(full, rel)
            elif stat.S_ISREG(st.st_mode):
                if name == ".DS_Store":
                    continue
                raw = full.read_bytes()
                is_exec = 1 if (st.st_mode & 0o111) != 0 else 0
                entries.append((rel, is_exec, len(raw), hashlib.sha256(raw).digest()))
            else:
                raise AssertionError(f"unsafe non-regular entry in skill tree: {rel}")

    walk(skill_root, "")
    entries.sort(key=lambda item: item[0].encode("utf-8"))

    hasher = hashlib.sha256()
    hasher.update(b"tide-tree-sha256/v1\x00")
    for rel, is_exec, size, digest in entries:
        rel_b = rel.encode("utf-8")
        hasher.update(struct.pack(">Q", len(rel_b)))
        hasher.update(rel_b)
        hasher.update(bytes([is_exec]))
        hasher.update(struct.pack(">Q", size))
        hasher.update(digest)
    return "tide-tree-sha256/v1:" + hasher.hexdigest()


def test_version_contract_and_skill_digest_zero_access(
    airlock_binary: Path, short_airlock_home: Path
) -> None:
    locked_home = short_airlock_home.parent / "noaccess"
    locked_home.mkdir(mode=0o700)
    os.chmod(locked_home, 0o000)
    try:
        zero_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(locked_home),
            "ROOT_KERNEL_HOME": str(locked_home),
            "AIRLOCK_HOME": str(locked_home / "airlock"),
        }
        human = subprocess.run(
            [str(airlock_binary), "version"],
            cwd="/tmp",
            env=zero_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert human.returncode == 0
        assert human.stdout == "airlock v0.1.0\n"
        assert human.stderr == ""

        as_json = subprocess.run(
            [str(airlock_binary), "version", "--json"],
            cwd="/tmp",
            env=zero_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert as_json.returncode == 0
        assert json.loads(as_json.stdout) == {"name": "airlock", "version": "0.1.0"}

        contract_proc = subprocess.run(
            [str(airlock_binary), "version", "--contract", "--json"],
            cwd="/tmp",
            env=zero_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert contract_proc.returncode == 0
        assert contract_proc.stderr == ""
        contract = json.loads(contract_proc.stdout)
        assert contract["schema"] == "tide.contract/v1"
        assert contract["tide_version"] == "1.0"
        surfaces = contract["surfaces"]
        assert set(surfaces.keys()) == {
            "doctor",
            "receipt",
            "mcp",
            "service",
            "clean",
            "config",
        }
        assert surfaces["receipt"] == {"supported": False}
        assert surfaces["mcp"] == {"supported": False}
        assert surfaces["service"] == {"supported": True, "transport": "uds"}
        assert surfaces["clean"] == {"supported": True, "scopes": ["global"]}
        assert surfaces["config"] == {"supported": True}
        assert "herdr-core-sessions/v1" in contract["capabilities"]

        expected_digest = _compute_tide_tree_sha256_v1(PAIRED_SKILL_DIR)
        assert contract["paired_skills"] == [
            {
                "name": "use-airlock",
                "relative_source_dir": "skills/use-airlock",
                "tree_digest": expected_digest,
            }
        ]
    finally:
        os.chmod(locked_home, 0o700)


def test_doctor_config_clean_and_daemon_lifecycle(
    airlock_binary: Path, short_airlock_home: Path
) -> None:
    isolated_xdg = short_airlock_home.parent / "s"
    isolated_xdg.mkdir(mode=0o700)
    env = os.environ.copy()
    env["AIRLOCK_HOME"] = str(short_airlock_home)
    env["XDG_STATE_HOME"] = str(isolated_xdg)
    env["AQUARIUM_CONTEXT"] = '{"v":1,"refs":["aq:aquarium:epic:EPIC-001"]}'

    # 1. Stopped doctor makes zero writes and exits 0 with status=ready, service_state=stopped.
    doc_stopped = subprocess.run(
        [str(airlock_binary), "doctor", "--contract", "--json"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert doc_stopped.returncode == 0, doc_stopped.stderr
    assert not short_airlock_home.exists()
    doc_payload = json.loads(doc_stopped.stdout)
    assert doc_payload["status"] == "ready"
    assert doc_payload["service_state"] == "stopped"
    check_ids = [c["id"] for c in doc_payload["checks"]]
    assert "herdr.cli_probe" in check_ids
    assert not any(c["status"] == "fail" for c in doc_payload["checks"])

    # 2. config show (read-only + names config path), init, duplicate init refusal (exit 2), and reset (--dry-run / --yes).
    cfg_file = short_airlock_home / "config.yaml"
    cfg_show = subprocess.run(
        [str(airlock_binary), "config", "show"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert cfg_show.returncode == 0
    assert str(cfg_file) in cfg_show.stdout
    assert not short_airlock_home.exists()

    cfg_init = subprocess.run(
        [str(airlock_binary), "config", "init"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert cfg_init.returncode == 0
    assert (short_airlock_home.stat().st_mode & 0o777) == 0o700
    assert (cfg_file.stat().st_mode & 0o777) == 0o600
    init_bytes = cfg_file.read_bytes()

    cfg_dup = subprocess.run(
        [str(airlock_binary), "config", "init"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert cfg_dup.returncode == 2

    cfg_dry = subprocess.run(
        [str(airlock_binary), "config", "reset", "--dry-run"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert cfg_dry.returncode == 0

    cfg_no_yes = subprocess.run(
        [str(airlock_binary), "config", "reset"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert cfg_no_yes.returncode == 2

    cfg_reset = subprocess.run(
        [str(airlock_binary), "config", "reset", "--yes"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert cfg_reset.returncode == 0
    assert cfg_file.read_bytes() == init_bytes

    # 3. Background daemon start -> doctor running -> status -> restart -> stop -> clean.
    started = subprocess.run(
        [str(airlock_binary), "daemon", "start", "--json"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert started.returncode == 0, started.stderr
    try:
        start_env = json.loads(started.stdout)
        assert start_env["ok"] is True
        assert start_env["data"]["service_state"] == "running"
        first_instance_id = start_env["data"]["instance_id"]
        assert first_instance_id

        doc_running = subprocess.run(
            [str(airlock_binary), "doctor", "--contract", "--json"],
            cwd="/tmp",
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert doc_running.returncode == 0
        assert json.loads(doc_running.stdout)["service_state"] == "running"

        restarted = subprocess.run(
            [str(airlock_binary), "daemon", "restart", "--json"],
            cwd="/tmp",
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert restarted.returncode == 0, restarted.stderr
        assert json.loads(restarted.stdout)["data"]["instance_id"] == first_instance_id
    finally:
        stopped = subprocess.run(
            [str(airlock_binary), "daemon", "stop", "--json"],
            cwd="/tmp",
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert stopped.returncode == 0, stopped.stderr

    status_after = subprocess.run(
        [str(airlock_binary), "daemon", "status", "--json"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert status_after.returncode == 0
    assert json.loads(status_after.stdout)["data"]["service_state"] == "stopped"

    # 4. Global clean rejects -C/--target and preserves config.yaml under --all.
    clean_scope_err = subprocess.run(
        [str(airlock_binary), "clean", "-C", "/tmp", "--all", "--json"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert clean_scope_err.returncode == 2
    assert json.loads(clean_scope_err.stdout)["error"]["code"] == "INVALID_USAGE"

    clean_dry = subprocess.run(
        [str(airlock_binary), "clean", "--all", "--dry-run", "--json"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert clean_dry.returncode == 0

    clean_all = subprocess.run(
        [str(airlock_binary), "clean", "--all", "--json"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert clean_all.returncode == 0
    assert (short_airlock_home / "config.yaml").is_file()


def test_markdown_link_checker_negative_mutation_sentinel(tmp_path: Path) -> None:
    """Prove link/anchor guardrail fails closed on broken anchors and skill link escapes (AQTEST-014)."""
    repo = tmp_path.resolve()
    doc = repo / "README.md"
    doc.write_text(
        "# Demo\n\nBroken [section](#nonexistent-anchor).\n", encoding="utf-8"
    )

    proc = subprocess.run(
        [sys.executable, "-I", "-B", str(LINK_CHECKER), "--repository", str(repo)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "nonexistent-anchor" in proc.stderr

    skills_dir = repo / "skills" / "use-airlock"
    skills_dir.mkdir(parents=True)
    doc.write_text("# Demo\n", encoding="utf-8")
    (skills_dir / "SKILL.md").write_text(
        "# Skill\n\nEscaping [root](../../README.md).\n",
        encoding="utf-8",
    )
    proc_escape = subprocess.run(
        [sys.executable, "-I", "-B", str(LINK_CHECKER), "--repository", str(repo)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_escape.returncode == 1
    assert "escapes skills/use-airlock/" in proc_escape.stderr
