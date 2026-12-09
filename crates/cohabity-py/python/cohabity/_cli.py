"""Console-script and `python -m cohabity` entrypoint delegating to `_cohabity`."""

import sys
from typing import NoReturn

from cohabity._cohabity import run_cli

SIGINT_EXIT_CODE = 130
CLI_PROGRAM_NAME = "cohabity"


def main() -> NoReturn:
    """Run the `cohabity` CLI using `sys.argv` and raise `SystemExit` with its exit code.

    The Rust CLI writes straight to file descriptors 1 and 2 and handles a closed stdout pipe
    itself, so only `Ctrl-C` needs translating here.
    """
    exit_code: int | None = None
    try:
        exit_code = run_cli([CLI_PROGRAM_NAME, *sys.argv[1:]])
        raise SystemExit(exit_code)
    except KeyboardInterrupt:
        raise SystemExit(SIGINT_EXIT_CODE if exit_code is None else exit_code) from None
