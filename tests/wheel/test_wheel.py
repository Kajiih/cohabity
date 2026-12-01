"""Verify built cohabity cp310-abi3 wheels and optional source distributions."""

# omni:disable-file [repeated-literal] -- CLI arguments read clearest inline; constants would only restate them

from __future__ import annotations

import dataclasses
import fcntl
import json
import os
import pathlib
import platform
import signal
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from .conftest import NativeRunner, Outcome, Venv, WheelArchive

MAX_WHEEL_BYTES = 15 * 1024 * 1024
EXTENSION_ENTRIES = frozenset(
    {"cohabity/_cohabity.abi3.so", "cohabity/_cohabity.pyd"}
)
REQUIRED_ENTRIES = frozenset(
    {
        "cohabity/__init__.py",
        "cohabity/__main__.py",
        "cohabity/_cli.py",
        "cohabity/_cohabity.pyi",
        "cohabity/py.typed",
    }
)


@dataclasses.dataclass(frozen=True, slots=True)
class CliCase:
    """One CLI invocation and its expected exit status and stream substrings."""

    args: Sequence[str]
    exit_code: int
    stdout_contains: str = ""
    stderr_contains: str = ""


CLI_CASES = (
    CliCase(("--version",), 0, stdout_contains="cohabity "),
    CliCase(("--help",), 0, stdout_contains="Usage: cohabity"),
    CliCase(("unknown-subcommand",), 2, stderr_contains="Usage:"),
)
MODULE_PARITY_FLAGS = ("--version", "--help")
CLOSED_PIPE_CASES = (
    CliCase(("--version",), 0),
    CliCase(("--help",), 0),
)


@pytest.fixture(scope="session")
def wheel_cli_outcomes(installed_venv: Venv) -> dict[tuple[str, ...], Outcome]:
    """Run each `CLI_CASES` invocation once per installed-wheel session."""
    executable = str(installed_venv.executable("cohabity"))
    return {
        tuple(case.args): installed_venv.run([executable, *case.args])
        for case in CLI_CASES
    }


@pytest.fixture(scope="session")
def native_cli_outcomes(native_runner: NativeRunner) -> dict[tuple[str, ...], Outcome]:
    """Run each `CLI_CASES` invocation once for the standalone reference binary."""
    return {tuple(case.args): native_runner.run(case.args) for case in CLI_CASES}


def test_wheel_archive_tag_and_size(wheel_artifact: pathlib.Path) -> None:
    """Verify the built wheel uses the `cp310-abi3` tag and fits within the size ceiling."""
    assert "-cp310-abi3-" in wheel_artifact.name
    assert wheel_artifact.stat().st_size <= MAX_WHEEL_BYTES


def test_wheel_archive_entries_and_no_scripts(wheel_archive: WheelArchive) -> None:
    """Verify required package files are present and no script stubs are packaged."""
    assert REQUIRED_ENTRIES <= wheel_archive.entries
    assert wheel_archive.script_entries == ()


def test_wheel_abi3_tag_and_single_extension(wheel_archive: WheelArchive) -> None:
    """Verify `.dist-info/WHEEL` declares `cp310-abi3` and packs one native extension."""
    assert len(wheel_archive.entries & EXTENSION_ENTRIES) == 1
    assert sum(name.endswith((".so", ".pyd")) for name in wheel_archive.entries) == 1
    assert "Tag: cp310-abi3-" in wheel_archive.wheel_metadata


def test_native_extension_exports_run_cli(installed_venv: Venv) -> None:
    """Verify the compiled extension imports cleanly and exposes callable `run_cli`."""
    outcome = installed_venv.run(
        [
            str(installed_venv.executable("python")),
            "-c",
            "from cohabity._cohabity import run_cli; assert callable(run_cli)",
        ]
    )
    assert outcome.exit_code == 0, outcome.stderr


@pytest.mark.skipif(
    sys.platform != "darwin" or platform.machine().lower() not in {"arm64", "aarch64"},
    reason="Apple Silicon Mach-O signature check",
)
def test_macos_extension_codesign(installed_venv: Venv) -> None:
    """Verify the installed `_cohabity.abi3.so` retains a valid Mach-O code signature."""
    locate = installed_venv.run(
        [
            str(installed_venv.executable("python")),
            "-c",
            "import cohabity._cohabity as m; print(m.__file__)",
        ]
    )
    assert locate.exit_code == 0, locate.stderr
    installed_venv.check(["codesign", "--verify", "--strict", locate.stdout.rstrip("\r\n")])


@pytest.mark.parametrize("case", CLI_CASES, ids=lambda case: "_".join(case.args))
def test_cli_subcommands(
    wheel_cli_outcomes: dict[tuple[str, ...], Outcome],
    case: CliCase,
) -> None:
    """Verify wheel console entrypoint exit codes and stream snippets across subcommands."""
    outcome = wheel_cli_outcomes[tuple(case.args)]
    assert outcome.exit_code == case.exit_code, outcome.stderr
    assert case.stdout_contains in outcome.stdout
    assert case.stderr_contains in outcome.stderr


@pytest.mark.parametrize("case", CLI_CASES, ids=lambda case: "_".join(case.args))
def test_native_binary_parity(
    native_cli_outcomes: dict[tuple[str, ...], Outcome],
    wheel_cli_outcomes: dict[tuple[str, ...], Outcome],
    case: CliCase,
) -> None:
    """Verify exact exit-code, stdout, and stderr parity against the standalone binary."""
    assert wheel_cli_outcomes[tuple(case.args)] == native_cli_outcomes[tuple(case.args)]


@pytest.mark.parametrize("cli_flag", MODULE_PARITY_FLAGS)
def test_python_module_entrypoint_parity(
    installed_venv: Venv,
    wheel_cli_outcomes: dict[tuple[str, ...], Outcome],
    cli_flag: str,
) -> None:
    """Verify `python -m cohabity` matches the installed `cohabity` console script."""
    via_module = installed_venv.run(
        [str(installed_venv.executable("python")), "-m", "cohabity", cli_flag]
    )
    assert via_module == wheel_cli_outcomes[(cli_flag,)]


@pytest.mark.parametrize("case", CLOSED_PIPE_CASES, ids=lambda case: "_".join(case.args))
def test_cli_closed_stdout_epipe(installed_venv: Venv, case: CliCase) -> None:
    """Verify CLI invocations exit cleanly without stderr noise on closed stdout pipes."""
    outcome = installed_venv.run_closed_stdout(
        [str(installed_venv.executable("cohabity")), *case.args]
    )
    assert outcome.exit_code == case.exit_code
    assert outcome.stdout == ""
    assert outcome.stderr == ""


def test_sdist_locked_build_and_version(sdist_venv: Venv) -> None:
    """Verify the source distribution builds cleanly with `--locked` and runs `--version`."""
    outcome = sdist_venv.run([str(sdist_venv.executable("cohabity")), "--version"])
    assert outcome.exit_code == 0, outcome.stderr
    assert outcome.stdout.startswith("cohabity ")


def test_wheel_end_to_end_reconciliation_parity(
    installed_venv: Venv,
    native_runner: NativeRunner,
    tmp_path: pathlib.Path,
) -> None:
    """Verify full apply/check/status/reset parity between the wheel CLI and native binary."""
    wheel_transcript = _run_reconciliation_lifecycle(
        [str(installed_venv.executable("cohabity"))],
        installed_venv,
        tmp_path / "wheel_case",
    )
    native_transcript = _run_reconciliation_lifecycle(
        [str(native_runner.binary)],
        installed_venv,
        tmp_path / "native_case",
    )
    assert wheel_transcript["exit_codes"] == [0, 1, 0, 0]
    assert wheel_transcript == native_transcript


@pytest.mark.skipif(os.name != "posix", reason="POSIX flock and SIGINT semantics")
def test_wheel_contended_flock_sigint_exits_130(
    installed_venv: Venv,
    tmp_path: pathlib.Path,
) -> None:
    """Verify SIGINT cancels a contended non-blocking flock wait with exit code 130 cleanly."""
    exit_code, stdout_text, stderr_text = _run_contended_flock_sigint(
        installed_venv,
        tmp_path / "flock_sigint",
    )
    assert exit_code == 130
    assert stdout_text == ""
    assert stderr_text == ""


def _run_contended_flock_sigint(
    installed_venv: Venv,
    case_dir: pathlib.Path,
) -> tuple[int, str, str]:
    """Hold `<stateDir>/lock`, wait for lock chmod (`0600`), send SIGINT, and capture result."""
    home_dir, manifest_path, state_dir = _setup_reconciliation_fixture(case_dir)
    state_dir.mkdir(mode=0o700, parents=True)
    lock_path = state_dir / "lock"
    with lock_path.open("a+", encoding="utf-8") as lock_file:
        os.chmod(lock_path, 0o644)
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        proc = subprocess.Popen(
            [
                str(installed_venv.executable("cohabity")),
                "--home",
                str(home_dir),
                "--manifest",
                str(manifest_path),
                "--state-dir",
                str(state_dir),
                "apply",
            ],
            cwd=installed_venv.root,
            env=_isolated_subprocess_env(installed_venv.env),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            _wait_for_lock_chmod(lock_path, proc)
            proc.send_signal(signal.SIGINT)
            stdout_text, stderr_text = proc.communicate(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    return proc.returncode, stdout_text, stderr_text


def _wait_for_lock_chmod(lock_path: pathlib.Path, proc: subprocess.Popen[str]) -> None:
    """Poll until the spawned CLI chmods `<stateDir>/lock` to `0600` before blocking on flock."""
    deadline = time.monotonic() + 10.0
    while (lock_path.stat().st_mode & 0o777) != 0o600:
        if proc.poll() is not None:
            stdout_text, stderr_text = proc.communicate(timeout=5)
            raise AssertionError(
                f"cohabity exited unexpectedly ({proc.returncode}): {stdout_text!r} {stderr_text!r}"
            )
        if time.monotonic() >= deadline:
            raise TimeoutError(f"timed out waiting for lock chmod on {lock_path}")
        time.sleep(0.01)  # omni:ignore [sleep-in-tests] -- polling external child lock fchmod before blocking flock wait


def _normalize_json_paths(payload: str, case_dir: pathlib.Path) -> object:
    """Normalize per-case temp root prefixes for cross-runner JSON report equality checks."""
    return json.loads(payload.replace(str(case_dir), "<CASE>"))


def _isolated_subprocess_env(base_env: Mapping[str, str]) -> dict[str, str]:
    """Strip host manifest and XDG state env vars so CLI discovery tests remain hermetic."""
    return {
        key: value
        for key, value in base_env.items()
        if key not in {"COHABITY_MANIFEST", "XDG_STATE_HOME"}
    }


def _setup_reconciliation_fixture(
    case_dir: pathlib.Path,
) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    """Create isolated home, manifest, desired, and state paths for lifecycle parity checks."""
    case_dir.mkdir(parents=True)
    home_dir = case_dir / "home"
    state_dir = case_dir / "state"
    home_dir.mkdir()
    desired_path = case_dir / "desired.json"
    desired_path.write_text('{"theme": "dark"}\n', encoding="utf-8")
    manifest_path = case_dir / "manifest.json"
    manifest_payload = {
        "version": 1,
        "files": [
            {
                "relPath": "app.json",
                "stateKey": "app",
                "mode": "0600",
                "desiredSourcePath": str(desired_path),
            }
        ],
    }
    manifest_path.write_text(json.dumps(manifest_payload), encoding="utf-8")
    return home_dir, manifest_path, state_dir


def _run_reconciliation_lifecycle(
    executable: Sequence[str],
    venv: Venv,
    case_dir: pathlib.Path,
) -> dict[str, object]:
    """Execute apply, drifted JSON check/status, and reset, returning a normalized transcript."""
    home_dir, manifest_path, state_dir = _setup_reconciliation_fixture(case_dir)
    base_args = [
        *executable,
        "--home",
        str(home_dir),
        "--manifest",
        str(manifest_path),
        "--state-dir",
        str(state_dir),
    ]
    clean_env = _isolated_subprocess_env(venv.env)
    outcomes = []
    for args in (
        [*base_args, "apply"],
        [*base_args, "--format", "json", "check"],
        [*base_args, "--format", "json", "status"],
        [*base_args, "reset", "--all"],
    ):
        if args[-1] == "check":
            (home_dir / "app.json").write_text('{"theme": "light"}\n', encoding="utf-8")
        completed = subprocess.run(
            args,
            cwd=venv.root,
            env=clean_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
            check=False,
        )
        outcomes.append(completed)
    backup = home_dir / "app.json.cohabity-old"
    return {
        "exit_codes": [step.returncode for step in outcomes],
        "stderrs": [step.stderr for step in outcomes],
        "apply_stdout": outcomes[0].stdout,
        "check_json": _normalize_json_paths(outcomes[1].stdout, case_dir),
        "status_json": _normalize_json_paths(outcomes[2].stdout, case_dir),
        "reset_stdout": outcomes[3].stdout,
        "backup_mode": backup.stat().st_mode & 0o777,
        "backup_text": backup.read_text(encoding="utf-8"),
    }
