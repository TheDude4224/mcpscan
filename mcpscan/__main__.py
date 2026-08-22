import sys

from .cli import main

# Guarded so that importing mcpscan.__main__ (tooling, doc generators, coverage
# collectors) does not run the CLI and exit the interpreter.
if __name__ == "__main__":
    sys.exit(main())
