"""
ClawGuard Approval Handlers
Human-in-the-loop approval for sensitive actions
"""

import sys
import asyncio
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Optional
import httpx

from .types import ApprovalRequest, ApprovalResponse, ApprovalConfig


class ApprovalHandler(ABC):
    """Base class for approval handlers."""
    
    @abstractmethod
    async def request_approval(self, request: ApprovalRequest) -> ApprovalResponse:
        """Request approval for an action."""
        pass


class TerminalApprovalHandler(ApprovalHandler):
    """Terminal-based approval - prompts user in CLI."""
    
    def __init__(self, config: Optional[dict] = None):
        cfg = config or {}
        self.timeout = cfg.get("timeout", 60)
    
    async def request_approval(self, request: ApprovalRequest) -> ApprovalResponse:
        """Prompt user in terminal for approval."""
        print("\n" + "=" * 60)
        print("🛡️  CLAWGUARD APPROVAL REQUIRED")
        print("=" * 60)
        print(f"Action Type: {request['action_type'].upper()}")
        print(f"Action:      {request['action']}")
        print(f"Reason:      {request['reason']}")
        print(f"Policy Rule: {request['policy_rule']}")
        print(f"Timeout:     {self.timeout}s")
        print("=" * 60)
        
        try:
            # Use asyncio for timeout
            loop = asyncio.get_event_loop()
            answer = await asyncio.wait_for(
                loop.run_in_executor(None, lambda: input("\nApprove this action? [y/N]: ")),
                timeout=self.timeout
            )
            approved = answer.lower() in ("y", "yes")
        except asyncio.TimeoutError:
            print("\n⏰ Approval timed out - DENIED")
            return {
                "id": request["id"],
                "approved": False,
                "reason": "Timeout",
                "timestamp": datetime.now(),
            }
        
        print("✅ APPROVED" if approved else "❌ DENIED")
        
        return {
            "id": request["id"],
            "approved": approved,
            "approver": "terminal_user",
            "reason": "User approved" if approved else "User denied",
            "timestamp": datetime.now(),
        }


class WebhookApprovalHandler(ApprovalHandler):
    """Webhook-based approval - sends request to external service."""
    
    def __init__(self, config: dict):
        self.webhook_url = config["webhook_url"]
        self.timeout = config.get("timeout", 60)
    
    async def request_approval(self, request: ApprovalRequest) -> ApprovalResponse:
        """Send approval request to webhook."""
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    self.webhook_url,
                    json={
                        "type": "approval_request",
                        "id": request["id"],
                        "action_type": request["action_type"],
                        "action": request["action"],
                        "reason": request["reason"],
                        "policy_rule": request["policy_rule"],
                        "timestamp": request["timestamp"].isoformat() if isinstance(request["timestamp"], datetime) else str(request["timestamp"]),
                        "timeout": request["timeout"],
                    },
                    timeout=self.timeout,
                )
                
                if response.status_code != 200:
                    raise Exception(f"Webhook returned {response.status_code}")
                
                result = response.json()
                
                return {
                    "id": request["id"],
                    "approved": result.get("approved", False),
                    "approver": result.get("approver"),
                    "reason": result.get("reason"),
                    "timestamp": datetime.now(),
                }
        except Exception as e:
            return {
                "id": request["id"],
                "approved": False,
                "reason": f"Webhook error: {str(e)}",
                "timestamp": datetime.now(),
            }


class AutoDenyHandler(ApprovalHandler):
    """Auto-deny handler - for testing or strict mode."""
    
    async def request_approval(self, request: ApprovalRequest) -> ApprovalResponse:
        return {
            "id": request["id"],
            "approved": False,
            "reason": "Auto-deny policy in effect",
            "timestamp": datetime.now(),
        }


class AutoApproveHandler(ApprovalHandler):
    """Auto-approve handler - USE WITH CAUTION, for testing only."""
    
    async def request_approval(self, request: ApprovalRequest) -> ApprovalResponse:
        print("⚠️  Auto-approve is enabled - this should only be used for testing!")
        return {
            "id": request["id"],
            "approved": True,
            "approver": "auto_approve",
            "reason": "Auto-approved (testing mode)",
            "timestamp": datetime.now(),
        }


def create_approval_handler(config: ApprovalConfig) -> ApprovalHandler:
    """Factory function to create approval handler from config."""
    method = config.get("method", "terminal")
    
    if method == "terminal":
        return TerminalApprovalHandler({"timeout": config.get("timeout", 60)})
    elif method == "webhook":
        if not config.get("webhook_url"):
            raise ValueError("webhook_url required for webhook approval")
        return WebhookApprovalHandler({
            "webhook_url": config["webhook_url"],
            "timeout": config.get("timeout", 60),
        })
    else:
        return TerminalApprovalHandler({"timeout": config.get("timeout", 60)})
