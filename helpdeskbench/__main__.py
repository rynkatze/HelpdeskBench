"""Allow running via `python3 -m helpdeskbench`."""

from .runner import main

if __name__ == "__main__":
    raise SystemExit(main())
