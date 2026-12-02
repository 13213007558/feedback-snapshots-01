Add request-scoped inference budgets. ``InferenceContext`` now accepts an
``InferenceBudget`` and an ``InferenceRecorder``, and ``NodeNG.infer_report``
returns an ``InferenceReport`` whose outcome distinguishes proven results,
budget exhaustion and genuinely uninferable results. Entering an inference
call costs one work unit and every result costs one, including results served
from the inference cache, so reuse is charged deterministically. Cycles are
reported by the recorder and a fresh request never inherits work already spent
by an earlier one.

Refs #3490
