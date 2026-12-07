"""`python -m logwatch ...`: the same command line as the `logwatch` script (the supervisor starts workers this way)."""
import sys

from .cli import main

sys.exit(main())
