"""Allow running the toolkit with `python -m phishing_analyzer`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
