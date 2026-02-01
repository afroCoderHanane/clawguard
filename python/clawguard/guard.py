"""
ClawGuard - Main Guard Class
Coordinates policy checks, approvals, and audit logging
"""

import uuid
from datetime import datetime
from typing import Callable, Any, Optional
import asyncio
import subprocess

from .types import Policy, CheckResult, Decision, ActionType
from .policy import PolicyEngine
from .audit import AuditLogger
from .approval import ApprovalHandler


class ClawGuardError(Exception):
    """Custom error for blocked actions."""
    
    def __init__(self, action_type: ActionType, action: str, reason: str):
        self.action_type = action_type
        self.action = action
        self.reason = reason
        super().__init__(f"ClawGuard blocked {action_type}: {action} - {reason}")


class ClawGuard:
    """Main ClawGuard class that coordinates policy checks, approvals, and logging."""
    
    def __init__(
        self,
        policy: Policy,
        logger: AuditLogger,
        approval: ApprovalHandler,
    ):
        self.policy = policy
        self.engine = PolicyEngine(policy)
        self.logger = logger
        self.approval = approval
    
    async def check_shell(self, command: str) -> CheckResult:
        """Check if a shell command is allowed."""
        check = self.engine.check_shell_command(command)
        
        decision: Decision
        reason: str
        
        if check["allowed"]:
            decision = "allow"
            reason = f"Matched rule: {check['rule']}"
        elif check["requires_approval"]:
            # Request human approval
            approved = await self.approval.request_approval({
                "id": self._generate_id(),
                "action_type": "shell",
                "action": command,
                "reason": f"Command requires approval: {check['rule']}",
                "policy_rule": check["rule"] or "",
                "timestamp": datetime.now(),
                "timeout": self.policy["approval"].get("timeout", 60),
            })
            
            decision = "approve" if approved["approved"] else "deny"
            reason = (
                f"Approved by {approved.get('approver', 'user')}"
                if approved["approved"]
                else f"Denied: {approved.get('reason', 'Not approved')}"
            )
        else:
            decision = "deny"
            reason = f"Blocked by rule: {check['rule']}"
        
        result: CheckResult = {
            "allowed": decision in ("allow", "approve"),
            "decision": decision,
            "reason": reason,
            "action_type": "shell",
            "action": command,
            "timestamp": datetime.now(),
            "policy_rule": check.get("rule"),
            "approval_id": None,
        }
        
        self.logger.log(result)
        return result
    
    async def check_file_read(self, file_path: str) -> CheckResult:
        """Check if file read is allowed."""
        check = self.engine.check_file_read(file_path)
        
        result: CheckResult = {
            "allowed": check["allowed"],
            "decision": "allow" if check["allowed"] else "deny",
            "reason": (
                f"Matched rule: {check['rule']}"
                if check["allowed"]
                else f"Blocked by rule: {check['rule']}"
            ),
            "action_type": "file_read",
            "action": file_path,
            "timestamp": datetime.now(),
            "policy_rule": check.get("rule"),
            "approval_id": None,
        }
        
        self.logger.log(result)
        return result
    
    async def check_file_write(self, file_path: str) -> CheckResult:
        """Check if file write is allowed."""
        check = self.engine.check_file_write(file_path)
        
        result: CheckResult = {
            "allowed": check["allowed"],
            "decision": "allow" if check["allowed"] else "deny",
            "reason": (
                f"Matched rule: {check['rule']}"
                if check["allowed"]
                else f"Blocked by rule: {check['rule']}"
            ),
            "action_type": "file_write",
            "action": file_path,
            "timestamp": datetime.now(),
            "policy_rule": check.get("rule"),
            "approval_id": None,
        }
        
        self.logger.log(result)
        return result
    
    async def check_network(self, url: str) -> CheckResult:
        """Check if network request is allowed."""
        check = self.engine.check_network(url)
        
        result: CheckResult = {
            "allowed": check["allowed"],
            "decision": "allow" if check["allowed"] else "deny",
            "reason": (
                f"Matched rule: {check['rule']}"
                if check["allowed"]
                else f"Blocked by rule: {check['rule']}"
            ),
            "action_type": "network",
            "action": url,
            "timestamp": datetime.now(),
            "policy_rule": check.get("rule"),
            "approval_id": None,
        }
        
        self.logger.log(result)
        return result
    
    def create_guarded_executors(
        self,
        shell: Optional[Callable] = None,
        read_file: Optional[Callable] = None,
        write_file: Optional[Callable] = None,
        fetch: Optional[Callable] = None,
    ) -> dict[str, Callable]:
        """Create guarded wrappers for common operations."""
        
        async def guarded_shell(command: str) -> Any:
            check = await self.check_shell(command)
            if not check["allowed"]:
                raise ClawGuardError("shell", command, check["reason"])
            if shell:
                return await shell(command) if asyncio.iscoroutinefunction(shell) else shell(command)
            # Default: use subprocess
            result = subprocess.run(command, shell=True, capture_output=True, text=True)
            return {"stdout": result.stdout, "stderr": result.stderr, "code": result.returncode}
        
        async def guarded_read_file(path: str) -> Any:
            check = await self.check_file_read(path)
            if not check["allowed"]:
                raise ClawGuardError("file_read", path, check["reason"])
            if read_file:
                return await read_file(path) if asyncio.iscoroutinefunction(read_file) else read_file(path)
            # Default: read file
            with open(path, "r") as f:
                return f.read()
        
        async def guarded_write_file(path: str, content: str) -> None:
            check = await self.check_file_write(path)
            if not check["allowed"]:
                raise ClawGuardError("file_write", path, check["reason"])
            if write_file:
                return await write_file(path, content) if asyncio.iscoroutinefunction(write_file) else write_file(path, content)
            # Default: write file
            with open(path, "w") as f:
                f.write(content)
        
        async def guarded_fetch(url: str, **kwargs) -> Any:
            check = await self.check_network(url)
            if not check["allowed"]:
                raise ClawGuardError("network", url, check["reason"])
            if fetch:
                return await fetch(url, **kwargs) if asyncio.iscoroutinefunction(fetch) else fetch(url, **kwargs)
            # Default: use httpx
            import httpx
            async with httpx.AsyncClient() as client:
                return await client.get(url, **kwargs)
        
        return {
            "shell": guarded_shell,
            "read_file": guarded_read_file,
            "write_file": guarded_write_file,
            "fetch": guarded_fetch,
        }
    
    def _generate_id(self) -> str:
        return f"cg_{int(datetime.now().timestamp() * 1000)}_{uuid.uuid4().hex[:9]}"
