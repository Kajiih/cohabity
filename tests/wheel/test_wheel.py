"""Verify built cohabity cp310-abi3 wheels and optional source distributions."""

# omni:disable-file [repeated-literal] -- CLI arguments read clearest inline; constants would only restate them

from __future__ import annotations

import dataclasses
import email.parser
import fcntl
import inspect
import json
import os
import pathlib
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
EXTENSION_ENTRY = "cohabity/_cohabity.abi3.so"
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
    CliCase(("--format", "json", "unknown-subcommand"), 2),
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
    assert EXTENSION_ENTRY in wheel_archive.entries
    assert sum(name.endswith(".so") for name in wheel_archive.entries) == 1
    assert "Tag: cp310-abi3-" in wheel_archive.wheel_metadata


def test_wheel_license_metadata(wheel_archive: WheelArchive) -> None:
    """Verify `.dist-info/METADATA` uses PEP 639 headers without legacy license fields."""
    headers = email.parser.Parser().parsestr(wheel_archive.metadata, headersonly=True)
    classifiers = headers.get_all("Classifier", [])
    assert headers.get("License-Expression")
    assert "License" not in headers
    assert not any(entry.startswith("License ::") for entry in classifiers)


def test_wheel_license_files(wheel_archive: WheelArchive) -> None:
    """Verify every declared `License-File` is bundled under `.dist-info/licenses/`."""
    headers = email.parser.Parser().parsestr(wheel_archive.metadata, headersonly=True)
    license_files = headers.get_all("License-File", [])
    assert license_files
    assert set(license_files) <= wheel_archive.license_entries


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


def test_cli_main_maps_keyboard_interrupt_to_130(installed_venv: Venv) -> None:
    """Verify `_cli.main` exits with 130 when `run_cli` raises `KeyboardInterrupt`."""
    script = inspect.cleandoc(
        """
        import cohabity._cli as cli

        def interrupt(_args):
            raise KeyboardInterrupt

        cli.run_cli = interrupt
        cli.main()
        """
    )
    outcome = installed_venv.run([str(installed_venv.executable("python")), "-c", script])
    assert outcome.exit_code == 130
    assert outcome.stderr == ""


def test_cli_main_preserves_committed_exit_code_on_late_keyboard_interrupt(
    installed_venv: Venv,
) -> None:
    """Verify `_cli.main` keeps Rust's exit code if `KeyboardInterrupt` arrives after `run_cli`."""
    script = inspect.cleandoc(
        """
        import builtins
        import cohabity._cli as cli

        real_system_exit = builtins.SystemExit

        class LateInterruptSystemExit(real_system_exit):
            interrupted_once = False

            def __init__(self, *args):
                if not type(self).interrupted_once:
                    type(self).interrupted_once = True
                    raise KeyboardInterrupt
                super().__init__(*args)

        cli.run_cli = lambda _args: 7
        builtins.SystemExit = LateInterruptSystemExit
        try:
            cli.main()
        finally:
            builtins.SystemExit = real_system_exit
        """
    )
    outcome = installed_venv.run([str(installed_venv.executable("python")), "-c", script])
    assert outcome.exit_code == 7
    assert outcome.stderr == ""


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS Mach-O signature check")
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
    installed_venv.check(["codesign", "--verify", "--strict", locate.stdout.rstrip("\n")])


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
    """Verify full validate/info/diff/apply/check/status/reset parity across wheel and binary."""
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
    assert wheel_transcript["exit_codes"] == [0, 0, 3, 0, 1, 0, 0]
    assert wheel_transcript == native_transcript


@pytest.mark.skipif(os.name != "posix", reason="POSIX flock and SIGINT semantics")
def test_wheel_extension_run_cli_drains_sigint_without_raising_keyboard_interrupt(
    installed_venv: Venv,
    tmp_path: pathlib.Path,
) -> None:
    """Verify `cohabity._cohabity.run_cli` returns 130 directly without raising KeyboardInterrupt."""
    script = (
        "import sys; "
        "from cohabity._cohabity import run_cli; "
        "code = run_cli(['cohabity', *sys.argv[1:]]); "
        "print(f'RETURNED:{code}')"
    )
    exit_code, stdout_text, stderr_text = _run_contended_flock_signal(
        [str(installed_venv.executable("python")), "-c", script],
        installed_venv,
        tmp_path / "direct_run_cli_sigint",
    )
    assert exit_code == 0
    assert stdout_text == "RETURNED:130\n"
    assert stderr_text == ""


@pytest.mark.skipif(os.name != "posix", reason="POSIX flock and signal semantics")
def test_wheel_extension_run_cli_propagates_non_sigint_signal_exception(
    installed_venv: Venv,
    tmp_path: pathlib.Path,
) -> None:
    """Verify custom non-KeyboardInterrupt Python signal exceptions cancel flock and propagate."""
    script = (
        "import signal, sys\n"
        "from cohabity._cohabity import run_cli\n"
        "signal.signal(signal.SIGUSR1, lambda _s, _f: (_ for _ in ()).throw(RuntimeError('custom signal')))\n"
        "try:\n"
        "    code = run_cli(['cohabity', *sys.argv[1:]])\n"
        "    print(f'RETURNED:{code}')\n"
        "except RuntimeError as err:\n"
        "    print(f'CAUGHT:{err}')\n"
    )
    exit_code, stdout_text, stderr_text = _run_contended_flock_signal(
        [str(installed_venv.executable("python")), "-c", script],
        installed_venv,
        tmp_path / "direct_run_cli_sigusr1",
        sig=signal.SIGUSR1,
    )
    assert exit_code == 0
    assert stdout_text == "CAUGHT:custom signal\n"
    assert stderr_text == ""


@pytest.mark.skipif(os.name != "posix", reason="POSIX flock and SIGINT semantics")
def test_wheel_contended_flock_sigint_exits_130(
    installed_venv: Venv,
    tmp_path: pathlib.Path,
) -> None:
    """Verify wheel SIGINT cancels a contended non-blocking flock wait with exit code 130 cleanly."""
    exit_code, stdout_text, stderr_text = _run_contended_flock_signal(
        [str(installed_venv.executable("cohabity"))],
        installed_venv,
        tmp_path / "flock_sigint_wheel",
    )
    assert exit_code == 130
    assert stdout_text == ""
    assert stderr_text == ""


@pytest.mark.skipif(os.name != "posix", reason="POSIX flock and SIGINT semantics")
def test_wheel_contended_flock_sigint_json_emits_v2_interrupted_envelope(
    installed_venv: Venv,
    tmp_path: pathlib.Path,
) -> None:
    """Verify wheel SIGINT under `--format json` emits a schema_version 2 interrupted envelope."""
    exit_code, stdout_text, stderr_text = _run_contended_flock_signal(
        [str(installed_venv.executable("cohabity"))],
        installed_venv,
        tmp_path / "flock_sigint_json_wheel",
        extra_args=("--format", "json"),
    )
    payload = json.loads(stdout_text)
    assert exit_code == 130
    assert stderr_text == ""
    assert payload["schema_version"] == 2
    assert payload["outcome"] == "interrupted"


@pytest.mark.skipif(os.name != "posix", reason="POSIX flock and SIGINT semantics")
def test_native_contended_flock_sigint_json_matches_wheel(
    installed_venv: Venv,
    native_runner: NativeRunner,
    tmp_path: pathlib.Path,
) -> None:
    """Verify the standalone native binary matches wheel SIGINT exit 130 and JSON v2 parity."""
    wheel_dir = tmp_path / "sigint_parity_wheel"
    native_dir = tmp_path / "sigint_parity_native"
    wheel_code, wheel_stdout, wheel_stderr = _run_contended_flock_signal(
        [str(installed_venv.executable("cohabity"))],
        installed_venv,
        wheel_dir,
        extra_args=("--format", "json"),
    )
    native_code, native_stdout, native_stderr = _run_contended_flock_signal(
        [str(native_runner.binary)],
        installed_venv,
        native_dir,
        extra_args=("--format", "json"),
    )
    assert native_code == wheel_code == 130
    assert native_stderr == wheel_stderr == ""
    assert _normalize_json_paths(native_stdout, native_dir) == _normalize_json_paths(
        wheel_stdout, wheel_dir
    )


def _run_contended_flock_signal(
    command_prefix: Sequence[str],
    installed_venv: Venv,
    case_dir: pathlib.Path,
    extra_args: Sequence[str] = (),
    sig: signal.Signals = signal.SIGINT,
) -> tuple[int, str, str]:
    """Hold `<stateDir>/lock`, wait for lock chmod (`0600`), send `sig`, and capture result."""
    home_dir, manifest_path, state_dir = _setup_reconciliation_fixture(case_dir)
    state_dir.mkdir(mode=0o700, parents=True)
    lock_path = state_dir / "lock"
    with lock_path.open("a+", encoding="utf-8") as lock_file:
        os.chmod(lock_path, 0o644)
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        proc = subprocess.Popen(
            [
                *command_prefix,
                *extra_args,
                "apply",
                "--home",
                str(home_dir),
                "--manifest",
                str(manifest_path),
                "--state-dir",
                str(state_dir),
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
            proc.send_signal(sig)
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
        "version": 2,
        "files": [
            {
                "relPath": "app.json",
                "stateKey": "app",
                "group": "ui",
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
    """Execute validate, info, diff, apply, drifted JSON check/status, and reset, returning a normalized transcript."""
    home_dir, manifest_path, state_dir = _setup_reconciliation_fixture(case_dir)
    host_flags = [
        "--home",
        str(home_dir),
        "--manifest",
        str(manifest_path),
        "--state-dir",
        str(state_dir),
    ]
    clean_env = _isolated_subprocess_env(venv.env)
    outcomes: dict[str, subprocess.CompletedProcess[str]] = {}
    order = (
        ("validate", [*executable, "validate", "--manifest", str(manifest_path), "--format", "json"]),
        ("info", [*executable, "info", *host_flags, "--format", "json"]),
        ("diff", [*executable, "diff", *host_flags]),
        ("apply", [*executable, "apply", *host_flags]),
        ("check", [*executable, "check", *host_flags, "--format", "json"]),
        ("status", [*executable, "status", *host_flags, "--format", "json"]),
        ("reset", [*executable, "reset", *host_flags, "--all"]),
    )
    for subcommand, args in order:
        if subcommand == "check":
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
        outcomes[subcommand] = completed
    backup = home_dir / "app.json.cohabity-old"
    return {
        "exit_codes": [outcomes[name].returncode for name, _ in order],
        "stderrs": [outcomes[name].stderr for name, _ in order],
        "validate_json": _normalize_json_paths(outcomes["validate"].stdout, case_dir),
        "info_json": _normalize_json_paths(outcomes["info"].stdout, case_dir),
        "diff_stdout": outcomes["diff"].stdout,
        "apply_stdout": outcomes["apply"].stdout,
        "check_json": _normalize_json_paths(outcomes["check"].stdout, case_dir),
        "status_json": _normalize_json_paths(outcomes["status"].stdout, case_dir),
        "reset_stdout": outcomes["reset"].stdout,
        "backup_mode": backup.stat().st_mode & 0o777,
        "backup_text": backup.read_text(encoding="utf-8"),
    }
