"""Machine learning predictor using the trained Phishing URL Detection model."""
import logging
import pickle
from pathlib import Path
from typing import Any, Dict, Optional
import pandas as pd

from .feature_extractor import URLFeatureExtractor

logger = logging.getLogger("cyberthreat.ml.predictor")

DEFAULT_MODEL_PATH = Path(__file__).parent / "models" / "phishing_model.pkl"


class ThreatPredictor:
    """Predictor using the trained GradientBoostingClassifier model."""

    def __init__(self, model_path: Optional[str] = None):
        self.model_path = Path(model_path) if model_path else DEFAULT_MODEL_PATH
        self.feature_extractor = URLFeatureExtractor()
        self.model: Optional[Any] = None
        self._is_loaded: bool = False
        self._load_model()

    @property
    def is_model_loaded(self) -> bool:
        """Check if the ML model is loaded and ready for inference."""
        return self._is_loaded

    def _load_model(self) -> None:
        """Load the serialized model from disk."""
        if not self.model_path.exists():
            logger.warning("ML model file not found at: %s", self.model_path)
            self._is_loaded = False
            return

        try:
            with open(self.model_path, "rb") as f:
                self.model = pickle.load(f)
            self._is_loaded = True
            logger.info("Successfully loaded ML model from %s", self.model_path)
        except Exception as exc:
            logger.exception(
                "Failed to load ML model from %s: %s", self.model_path, exc
            )
            self._is_loaded = False

    def predict(self, url: str) -> Dict[str, Any]:
        """Perform real ML inference on the given URL."""
        feature_vector = self.feature_extractor.extract_features(url)
        features_dict = self.feature_extractor.extract_features_dict(url)

        if not self._is_loaded or self.model is None:
            return {
                "status": "model_not_loaded",
                "url": url,
                "prediction": None,
                "is_phishing": None,
                "phishing_probability": None,
                "safe_probability": None,
                "features": features_dict,
            }

        feature_names = getattr(
            self.model, "feature_names_in_", self.feature_extractor.FEATURE_NAMES
        )
        input_df = pd.DataFrame([feature_vector], columns=feature_names)
        raw_prediction = int(self.model.predict(input_df)[0])

        # Model classes are [-1, 1] where:
        # -1 = Phishing / Malicious
        #  1 = Legitimate / Safe
        is_phishing = raw_prediction == -1

        phishing_prob = None
        safe_prob = None

        if hasattr(self.model, "predict_proba"):
            probs = self.model.predict_proba(input_df)[0]
            # classes_ is [-1, 1], so index 0 = phishing prob, index 1 = safe prob
            phishing_prob = float(probs[0])
            safe_prob = float(probs[1])

        return {
            "status": "success",
            "url": url,
            "prediction": raw_prediction,
            "is_phishing": is_phishing,
            "phishing_probability": (
                round(phishing_prob, 4) if phishing_prob is not None else None
            ),
            "safe_probability": (
                round(safe_prob, 4) if safe_prob is not None else None
            ),
            "feature_count": len(feature_vector),
            "features": features_dict,
        }

