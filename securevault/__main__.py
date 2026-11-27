"""Allow `python -m securevault ...` to run the CLI."""

from securevault.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
