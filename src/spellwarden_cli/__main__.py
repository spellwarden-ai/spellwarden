"""`python -m spellwarden_cli`: the form every wrapper uses (spec 6.1). Since 1.31.0 through `spellwarden_cli.entry`, so
`python -m spellwarden_cli guard ...` takes the guard's fast path too."""
import sys

from spellwarden_cli.entry import main

sys.exit(main())
