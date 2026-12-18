"""Adapter for Person 2's Machine Learning URL Classifier.

Agreed interface:
    predict_url(url: str) -> dict

Expected response shape:
    {
        "status": "suspicious",      # one of: safe, suspicious, malicious, unknown
        "risk_score": 78,            # numeric 0..100
        "threat_type": "phishing",   # non-empty string
        "reason": [                  # list of human-readable explanations
            "Suspicious domain pattern",
            "Unusual URL structure"
        ]
    }

IMPORTANT:
This adapter NEVER fabricates fake ML predictions when the model is unavailable or fails.
Instead, it returns `available=False, status=ThreatStatus.UNKNOWN` so the Risk Engine can
apply a conservative warning policy.
"""

from __future__ import annotations

from collections.abc import Callable
import importlib
import logging
from typing import Any

from app.schemas import MLPredictionResult, ThreatStatus

logger = logging.getLogger(__name__)

PredictFn = Callable[[str], dict[str, Any]]
VALID_STATUSES = {item.value for item in ThreatStatus}


def load_predict_callable(module_path: str | None) -> PredictFn | None:
    """Dynamically import Person 2's predict_url callable from 'package.module:func'."""
    if not module_path:
        return None
    try:
        if ":" in module_path:
            mod_name, attr_name = module_path.split(":", 1)
        else:
            mod_name, attr_name = module_path, "predict_url"
        module = importlib.import_module(mod_name)
        func = getattr(module, attr_name)
        if not callable(func):
            logger.error("Configured ML target '%s' is not callable.", module_path)
            return None
        logger.info("Loaded ML prediction callable from '%s'.", module_path)
        return func
    except Exception as exc:
        logger.warning("Failed to load ML module '%s': %s", module_path, exc)
        return None


class MLModelAdapter:
    """Safe wrapper around Person 2's predict_url(url: str) -> dict function."""

    def __init__(self, predict_fn: PredictFn | None = None, module_path: str | None = None) -> None:
        self._predict_fn: PredictFn | None = predict_fn or load_predict_callable(module_path)

    @property
    def is_loaded(self) -> bool:
        return self._predict_fn is not None

    def set_predict_fn(self, predict_fn: PredictFn | None) -> None:
        """Allow runtime registration or replacement of Person 2's predict_url function."""
        self._predict_fn = predict_fn

    def predict(self, normalized_url: str) -> MLPredictionResult:
        """Invoke the ML model and validate its output without ever fabricating results."""
        if self._predict_fn is None:
            return MLPredictionResult(
                available=False,
                status=ThreatStatus.UNKNOWN,
                risk_score=None,
                threat_type="unverified",
                reasons=["ML classification model is currently unavailable."],
                error="model_unavailable",
            )

        try:
            raw = self._predict_fn(normalized_url)
        except Exception as exc:
            logger.exception("ML model raised an error while predicting URL.")
            return MLPredictionResult(
                available=False,
                status=ThreatStatus.UNKNOWN,
                risk_score=None,
                threat_type="unverified",
                reasons=["ML classification failed; applying conservative warning policy."],
                error=f"prediction_error: {exc}",
            )

        return self._validate_response(raw)

    @staticmethod
    def _validate_response(raw: Any) -> MLPredictionResult:
        if not isinstance(raw, dict):
            logger.warning("ML model returned non-dict response: %s", type(raw).__name__)
            return MLPredictionResult(
                available=False,
                status=ThreatStatus.UNKNOWN,
                risk_score=None,
                threat_type="unverified",
                reasons=["ML model returned an invalid response format."],
                error="invalid_response_type",
            )

        raw_status = str(raw.get("status", "")).strip().lower()
        if raw_status not in VALID_STATUSES:
            logger.warning("ML model returned unrecognized status: %r", raw.get("status"))
            return MLPredictionResult(
                available=False,
                status=ThreatStatus.UNKNOWN,
                risk_score=None,
                threat_type="unverified",
                reasons=["ML model returned an unrecognized classification status."],
                error="invalid_status",
            )

        raw_score = raw.get("risk_score")
        parsed_score: int | None = None
        if raw_score is not None:
            if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
                logger.warning("ML model returned invalid risk_score: %r", raw_score)
                return MLPredictionResult(
                    available=False,
                    status=ThreatStatus.UNKNOWN,
                    risk_score=None,
                    threat_type="unverified",
                    reasons=["ML model returned an invalid risk score."],
                    error="invalid_risk_score",
                )
            if not (0 <= raw_score <= 100):
                logger.warning("ML model returned out-of-range risk_score: %r", raw_score)
                return MLPredictionResult(
                    available=False,
                    status=ThreatStatus.UNKNOWN,
                    risk_score=None,
                    threat_type="unverified",
                    reasons=["ML model returned an out-of-range risk score."],
                    error="out_of_range_risk_score",
                )
            parsed_score = int(round(raw_score))

        threat_type = str(raw.get("threat_type") or "unknown").strip().lower() or "unknown"

        raw_reasons = raw.get("reason")
        if raw_reasons is None:
            reasons: list[str] = []
        elif isinstance(raw_reasons, list):
            reasons = [str(item).strip() for item in raw_reasons if str(item).strip()]
        elif isinstance(raw_reasons, str) and raw_reasons.strip():
            reasons = [raw_reasons.strip()]
        else:
            reasons = []

        # Missing risk_score / confidence -> treat conservatively as unknown if status wasn't already malicious
        if parsed_score is None and raw_status != ThreatStatus.MALICIOUS.value:
            reasons.append("ML model did not provide a risk confidence score.")
            return MLPredictionResult(
                available=True,
                status=ThreatStatus.UNKNOWN,
                risk_score=None,
                threat_type=threat_type,
                reasons=reasons,
                error="missing_confidence",
            )

        return MLPredictionResult(
            available=True,
            status=ThreatStatus(raw_status),
            risk_score=parsed_score,
            threat_type=threat_type,
            reasons=reasons,
        )
