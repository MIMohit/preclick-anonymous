import pytest


@pytest.fixture(scope="session")
def synthetic_root(tmp_path_factory):
    """SYNTHETIC TEST FIXTURES (tests/pc2/fixtures/synth.py). Never results."""
    from pc2.fixtures.synth import build
    root = tmp_path_factory.mktemp("synthetic")
    build(str(root), n=24, seed=1234)
    return str(root)


@pytest.fixture(scope="session")
def synthetic_trials(synthetic_root):
    from pc2.analysis.load import find_trials
    return find_trials(synthetic_root)
