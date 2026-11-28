# tests/conftest.py puts tests/ on sys.path, and pytest's default "prepend" import mode then
# imports this directory as the top-level package "pc2", shadowing the real pc2 package.
# Extend this package's search path with the real pc2/ so `import pc2.corpus` etc. resolve
# to the production code while test modules stay importable as pc2.test_*.
import os as _os

_real = _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))), "pc2")
if _os.path.abspath(_os.path.dirname(__file__)) != _real and _real not in __path__:
    __path__.append(_real)
