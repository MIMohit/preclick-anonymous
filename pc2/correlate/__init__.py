"""PreClick v2 correlator: blind detector, scorer, calibration.

Isolation rule: no module here imports pc2.observe.reference or opens ledger.json,
witness.json or anything under a trial's reference/ directory (tests/pc2/test_isolation.py).
"""
from .clock import CLOCK_MODES, ClockMapper  # noqa: F401
from .binding import BINDING_MODES, Binder  # noqa: F401
from .detect import (CONFIDENCE_MODES, CONTRADICTION_MODES, detect, detect_trial,  # noqa: F401
                     load_detector_inputs)
from .score import match_events, prf, score, t_int_boot  # noqa: F401
from .calibrate import calibrate, cross_validate, fit_reliabilities  # noqa: F401
