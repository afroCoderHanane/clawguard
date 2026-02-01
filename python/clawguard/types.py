"""
ClawGuard Type Definitions
"""

from typing import TypedDict, Literal, Optional, Any
from datetime import datetime


Decision = Literal["allow", "deny", "approve", "timeout"]
ActionType = Literal["shell", "file_read", "file_write", "network", "browser"]
PolicyMode = Literal["allowlist", "blocklist"]
ApprovalMethod = Literal["terminal", "slack", "telegram", "webhook"]


class ShellPolicy(TypedDict):
    mode: PolicyMode
    allowed: list[str]
    blocked: list[str]
    require_approval: list[str]


class FilesystemPolicy(TypedDict):
    read: list[str]
    write: list[str]
    blocked: list[str]


class NetworkPolicy(TypedDict):
    mode: PolicyMode
    allowed_domains: list[str]
    blocked_domains: list[str]
    blocked_patterns: list[str]


class ApprovalConfig(TypedDict, total=False):
    method: ApprovalMethod
    timeout: int
    default_on_timeout: Literal["allow", "deny"]
    webhook_url: Optional[str]
    slack_channel: Optional[str]
    telegram_chat_id: Optional[str]


class AuditConfig(TypedDict, total=False):
    enabled: bool
    output: str
    include_allowed: bool
    include_blocked: bool
    include_approved: bool


class Policy(TypedDict):
    version: int
    name: str
    shell: ShellPolicy
    filesystem: FilesystemPolicy
    network: NetworkPolicy
    approval: ApprovalConfig
    audit: AuditConfig


class CheckResult(TypedDict):
    allowed: bool
    decision: Decision
    reason: str
    action_type: ActionType
    action: str
    timestamp: datetime
    policy_rule: Optional[str]
    approval_id: Optional[str]


class AuditEntry(TypedDict, total=False):
    id: str
    timestamp: str
    action_type: ActionType
    action: str
    decision: Decision
    reason: str
    policy_rule: Optional[str]
    approval_id: Optional[str]
    context: Optional[dict[str, Any]]


class ApprovalRequest(TypedDict):
    id: str
    action_type: ActionType
    action: str
    reason: str
    policy_rule: str
    timestamp: datetime
    timeout: int


class ApprovalResponse(TypedDict, total=False):
    id: str
    approved: bool
    approver: Optional[str]
    reason: Optional[str]
    timestamp: datetime
