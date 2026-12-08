"""taintwall: an information-flow firewall for LLM agents and MCP tool servers."""

__version__ = "0.1.0"

from .engine import Decision, Engine, Violation
from .labels import Conf, Integ, Severity
from .policy import DetectionConfig, Policy, ToolRule

__all__ = [
    "Conf",
    "Decision",
    "DetectionConfig",
    "Engine",
    "Integ",
    "Policy",
    "Severity",
    "ToolRule",
    "Violation",
    "__version__",
]
