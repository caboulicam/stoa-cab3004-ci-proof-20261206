"""Install the addressed volume JWKS fixture in the replay copy only."""

from pathlib import Path
import sys

original, fixture = map(Path, sys.argv[1:])
script = original.read_text()
start = script.index('swap_jwks() {\n')
next_function = script.index('\nwait_for_signature_rejection() {', start)
original.write_text(script[:start] + fixture.read_text() + script[next_function:])
