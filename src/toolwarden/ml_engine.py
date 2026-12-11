"""Local Indirect Prompt Injection (IPI) detection.

Runs a quantized ModernBERT classifier through ONNX Runtime on CPU (target <25 ms per
inspection). The model and tokenizer are loaded from local files; no data leaves the host.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel


class DetectionResult(BaseModel):
    """Classifier verdict for one piece of text."""

    is_injection: bool
    score: float
    latency_ms: float


class InjectionDetector:
    """ONNX Runtime wrapper around the ModernBERT IPI classifier."""

    def __init__(self, model_path: Path, tokenizer_path: Path, threshold: float = 0.5) -> None:
        self.model_path = model_path
        self.tokenizer_path = tokenizer_path
        self.threshold = threshold

    def load(self) -> None:
        """Load the tokenizer and create the ONNX inference session."""
        raise NotImplementedError

    def predict(self, text: str) -> DetectionResult:
        """Classify ``text`` as benign or prompt injection."""
        raise NotImplementedError
