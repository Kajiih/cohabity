"""Type stubs for the compiled `cohabity._cohabity` CPython extension."""

from collections.abc import Sequence


def run_cli(args: Sequence[str]) -> int:
    """Run the `cohabity` CLI with `args` (`args[0]` is the executable name, matching `sys.argv`).

    Translates `SIGINT` (`KeyboardInterrupt`) into cooperative cancellation (`130`) and drains
    late `KeyboardInterrupt` after exit, while propagating non-`KeyboardInterrupt` signal
    exceptions.
    """
    ...
