"""
ClawGuard - Runtime Security for AI Agents

A security layer that monitors and controls what AI agents can do.
Think of it as a firewall for your AI assistant.
"""

from .guard import ClawGuard, ClawGuardError
from .policy import PolicyEngine, load_policy
from .audit import AuditLogger
from .approval import (
    ApprovalHandler,
    TerminalApprovalHandler,
    WebhookApprovalHandler,
    AutoDenyHandler,
    AutoApproveHandler,
    create_approval_handler,
)
from .types import (
    Policy,
    CheckResult,
    ApprovalRequest,
    ApprovalResponse,
    Decision,
    ActionType,
)

__version__ = "0.1.0"
__all__ = [
    # Core
    "ClawGuard",
    "ClawGuardError",
    # Policy
    "PolicyEngine",
    "load_policy",
    # Audit
    "AuditLogger",
    # Approval
    "ApprovalHandler",
    "TerminalApprovalHandler",
    "WebhookApprovalHandler",
    "AutoDenyHandler",
    "AutoApproveHandler",
    "create_approval_handler",
    # Types
    "Policy",
    "CheckResult",
    "ApprovalRequest",
    "ApprovalResponse",
    "Decision",
    "ActionType",
]
