"""Allow running LinkGuard directly via `python -m linkguard`."""

from linkguard.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
