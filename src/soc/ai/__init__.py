"""Optional AI foundation: synthetic data only, human approval always.

The core SOC works without this package. Nothing here has shell
access, picks targets, runs exploits or talks to a network. A local
model may later be plugged in behind the ``LocalModelClient``
interface; its output is treated as untrusted and validated before
use, with a rule-based fallback when validation fails.
"""

from .analysis import (
    LocalModelClient,
    RuleBasedAnalyser,
    analyse_with_fallback,
    validate_ai_output,
)
from .approval import ApprovalError, ApprovalWorkflow, AuditRecord
from .catalogue import Catalogue, CatalogueError, load_catalogue, validate_catalogue
from .evaluation import evaluate_predictions

__all__ = [
    "ApprovalError",
    "ApprovalWorkflow",
    "AuditRecord",
    "Catalogue",
    "CatalogueError",
    "LocalModelClient",
    "RuleBasedAnalyser",
    "analyse_with_fallback",
    "evaluate_predictions",
    "load_catalogue",
    "validate_ai_output",
    "validate_catalogue",
]
