"""
ClawGuard Audit Logger
Full trail of every action and decision
"""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Optional, Literal
from dataclasses import dataclass, asdict
import uuid

from .types import CheckResult, Decision, ActionType, AuditEntry


@dataclass
class AuditLoggerConfig:
    enabled: bool = True
    output: str = "./clawguard-audit.jsonl"
    include_allowed: bool = False
    include_blocked: bool = True
    include_approved: bool = True
    console_output: bool = False


class AuditLogger:
    """Logs all ClawGuard decisions to a JSONL file."""
    
    def __init__(self, config: Optional[dict] = None):
        cfg = config or {}
        self.enabled = cfg.get("enabled", True)
        self.output = cfg.get("output", "./clawguard-audit.jsonl")
        self.include_allowed = cfg.get("include_allowed", False)
        self.include_blocked = cfg.get("include_blocked", True)
        self.include_approved = cfg.get("include_approved", True)
        self.console_output = cfg.get("console_output", False)
    
    def log(self, result: CheckResult) -> None:
        """Log a check result."""
        if not self.enabled:
            return
        
        decision = result["decision"]
        
        # Check if we should log this decision type
        if decision == "allow" and not self.include_allowed:
            return
        if decision == "deny" and not self.include_blocked:
            return
        if decision == "approve" and not self.include_approved:
            return
        
        entry: AuditEntry = {
            "id": f"audit_{uuid.uuid4().hex[:12]}",
            "timestamp": result["timestamp"].isoformat() if isinstance(result["timestamp"], datetime) else str(result["timestamp"]),
            "action_type": result["action_type"],
            "action": result["action"],
            "decision": decision,
            "reason": result["reason"],
            "policy_rule": result.get("policy_rule"),
            "approval_id": result.get("approval_id"),
        }
        
        # Write to file
        self._write_entry(entry)
        
        # Console output if enabled
        if self.console_output:
            icon = {"allow": "✅", "deny": "❌", "approve": "👤", "timeout": "⏰"}.get(decision, "?")
            print(f"{icon} [{entry['action_type']}] {entry['action']} - {entry['reason']}")
    
    def _write_entry(self, entry: AuditEntry) -> None:
        """Write an entry to the log file."""
        output_path = Path(self.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(output_path, "a") as f:
            f.write(json.dumps(entry, default=str) + "\n")
    
    def query(
        self,
        since: Optional[datetime] = None,
        until: Optional[datetime] = None,
        decision: Optional[Decision] = None,
        action_type: Optional[ActionType] = None,
        limit: int = 100,
    ) -> list[AuditEntry]:
        """Query the audit log."""
        output_path = Path(self.output)
        if not output_path.exists():
            return []
        
        results = []
        with open(output_path, "r") as f:
            for line in f:
                if not line.strip():
                    continue
                entry = json.loads(line)
                
                # Apply filters
                if since:
                    entry_time = datetime.fromisoformat(entry["timestamp"].replace("Z", "+00:00"))
                    if entry_time < since:
                        continue
                if until:
                    entry_time = datetime.fromisoformat(entry["timestamp"].replace("Z", "+00:00"))
                    if entry_time > until:
                        continue
                if decision and entry["decision"] != decision:
                    continue
                if action_type and entry["action_type"] != action_type:
                    continue
                
                results.append(entry)
                if len(results) >= limit:
                    break
        
        return results
    
    def generate_report(self) -> dict:
        """Generate a summary report from the audit log."""
        entries = self.query(limit=10000)
        
        by_decision = {"allow": 0, "deny": 0, "approve": 0, "timeout": 0}
        by_action_type = {"shell": 0, "file_read": 0, "file_write": 0, "network": 0, "browser": 0}
        
        for entry in entries:
            decision = entry.get("decision", "")
            if decision in by_decision:
                by_decision[decision] += 1
            
            action_type = entry.get("action_type", "")
            if action_type in by_action_type:
                by_action_type[action_type] += 1
        
        return {
            "total_entries": len(entries),
            "by_decision": by_decision,
            "by_action_type": by_action_type,
        }
