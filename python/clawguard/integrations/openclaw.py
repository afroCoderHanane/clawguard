"""
ClawGuard OpenClaw Integration
Drop-in security layer for OpenClaw agents
"""

from typing import Callable, Any, Optional
from functools import wraps
import asyncio

from ..guard import ClawGuard, ClawGuardError
from ..policy import load_policy
from ..audit import AuditLogger
from ..approval import create_approval_handler
from ..types import Policy, CheckResult


async def create_openclaw_guard(
    policy_path: Optional[str] = None,
    policy: Optional[Policy] = None,
    on_block: Optional[Callable[[CheckResult], None]] = None,
    on_approval: Optional[Callable[[CheckResult], None]] = None,
    strict: bool = False,
) -> dict:
    """
    Creates a ClawGuard instance configured for OpenClaw.
    
    Args:
        policy_path: Path to policy YAML file
        policy: Policy dict (alternative to policy_path)
        on_block: Callback when an action is blocked
        on_approval: Callback when an action is approved
        strict: If True, raises on block. If False, returns error dict.
    
    Returns:
        dict with guard, logger, and wrapper functions
    """
    if policy is None:
        policy = load_policy(policy_path or "clawguard.yaml")
    
    logger = AuditLogger({
        "enabled": policy.get("audit", {}).get("enabled", True),
        "output": policy.get("audit", {}).get("output", "./clawguard-audit.jsonl"),
        "include_allowed": policy.get("audit", {}).get("include_allowed", False),
        "include_blocked": policy.get("audit", {}).get("include_blocked", True),
        "include_approved": policy.get("audit", {}).get("include_approved", True),
        "console_output": True,
    })
    
    approval = create_approval_handler(policy.get("approval", {"method": "terminal"}))
    guard = ClawGuard(policy, logger, approval)
    
    def wrap_bash(original_bash: Callable) -> Callable:
        """Wrap OpenClaw's bash skill."""
        @wraps(original_bash)
        async def wrapped(command: str, *args, **kwargs):
            result = await guard.check_shell(command)
            
            if not result["allowed"]:
                if on_block:
                    on_block(result)
                if strict:
                    raise ClawGuardError("shell", command, result["reason"])
                return {
                    "error": True,
                    "message": f"ClawGuard blocked: {result['reason']}",
                    "clawguard": result,
                }
            
            if on_approval:
                on_approval(result)
            
            if asyncio.iscoroutinefunction(original_bash):
                return await original_bash(command, *args, **kwargs)
            return original_bash(command, *args, **kwargs)
        
        return wrapped
    
    def wrap_file_read(original_read: Callable) -> Callable:
        """Wrap OpenClaw's file read operations."""
        @wraps(original_read)
        async def wrapped(path: str, *args, **kwargs):
            result = await guard.check_file_read(path)
            
            if not result["allowed"]:
                if on_block:
                    on_block(result)
                if strict:
                    raise ClawGuardError("file_read", path, result["reason"])
                return {
                    "error": True,
                    "message": f"ClawGuard blocked: {result['reason']}",
                    "clawguard": result,
                }
            
            if asyncio.iscoroutinefunction(original_read):
                return await original_read(path, *args, **kwargs)
            return original_read(path, *args, **kwargs)
        
        return wrapped
    
    def wrap_file_write(original_write: Callable) -> Callable:
        """Wrap OpenClaw's file write operations."""
        @wraps(original_write)
        async def wrapped(path: str, content: Any, *args, **kwargs):
            result = await guard.check_file_write(path)
            
            if not result["allowed"]:
                if on_block:
                    on_block(result)
                if strict:
                    raise ClawGuardError("file_write", path, result["reason"])
                return {
                    "error": True,
                    "message": f"ClawGuard blocked: {result['reason']}",
                    "clawguard": result,
                }
            
            if asyncio.iscoroutinefunction(original_write):
                return await original_write(path, content, *args, **kwargs)
            return original_write(path, content, *args, **kwargs)
        
        return wrapped
    
    def wrap_fetch(original_fetch: Callable) -> Callable:
        """Wrap OpenClaw's fetch/HTTP operations."""
        @wraps(original_fetch)
        async def wrapped(url: str, *args, **kwargs):
            result = await guard.check_network(url)
            
            if not result["allowed"]:
                if on_block:
                    on_block(result)
                if strict:
                    raise ClawGuardError("network", url, result["reason"])
                return {
                    "error": True,
                    "message": f"ClawGuard blocked: {result['reason']}",
                    "clawguard": result,
                }
            
            if asyncio.iscoroutinefunction(original_fetch):
                return await original_fetch(url, *args, **kwargs)
            return original_fetch(url, *args, **kwargs)
        
        return wrapped
    
    async def skill_middleware(
        skill_name: str,
        action: str,
        params: dict,
        next_fn: Callable,
    ) -> Any:
        """Middleware for OpenClaw skill execution."""
        skill_checks = {
            "bash": lambda: guard.check_shell(params.get("command", action)),
            "shell": lambda: guard.check_shell(params.get("command", action)),
            "read_file": lambda: guard.check_file_read(params.get("path", action)),
            "write_file": lambda: guard.check_file_write(params.get("path", action)),
            "fetch": lambda: guard.check_network(params.get("url", action)),
            "http": lambda: guard.check_network(params.get("url", action)),
            "browser": lambda: guard.check_network(params.get("url", action)),
        }
        
        check_fn = skill_checks.get(skill_name.lower())
        
        if check_fn:
            result = await check_fn()
            if not result["allowed"]:
                if on_block:
                    on_block(result)
                return {
                    "blocked": True,
                    "reason": result["reason"],
                    "clawguard": result,
                }
        
        return await next_fn() if asyncio.iscoroutinefunction(next_fn) else next_fn()
    
    return {
        "guard": guard,
        "logger": logger,
        "wrap_bash": wrap_bash,
        "wrap_file_read": wrap_file_read,
        "wrap_file_write": wrap_file_write,
        "wrap_fetch": wrap_fetch,
        "skill_middleware": skill_middleware,
    }
