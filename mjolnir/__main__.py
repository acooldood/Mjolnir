"""Allow python -m mjolnir to run the CLI."""

from .cli import main

raise SystemExit(main())
