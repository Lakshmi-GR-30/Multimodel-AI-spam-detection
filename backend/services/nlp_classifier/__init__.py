"""Step 3: Text & Transcript Scam Classification Engine package."""

from services.nlp_classifier.llm_reasoner import LlmScamReasoner, get_llm_reasoner
from services.nlp_classifier.local_classifier import LocalScamClassifier
from services.nlp_classifier.schemas import (
    DetectedSpan,
    HighlightedPhraseReason,
    LocalClassificationResult,
    NlpAnalyzeRequest,
    SemanticScamAssessment,
)

__all__ = [
    "DetectedSpan",
    "HighlightedPhraseReason",
    "LlmScamReasoner",
    "LocalClassificationResult",
    "LocalScamClassifier",
    "NlpAnalyzeRequest",
    "SemanticScamAssessment",
    "get_llm_reasoner",
]
