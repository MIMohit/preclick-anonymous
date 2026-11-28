"""PreClick v2 analysis: loading trial dirs, metrics aggregation, statistics, figures."""
from .load import SyntheticDataError, find_trials, load_run, load_trial  # noqa: F401
from .stats import bootstrap_ci, factor_effects, firth_logit, wilson  # noqa: F401
