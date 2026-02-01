"""
ClawGuard Policy Engine
Parses and evaluates security policies
"""

import os
import re
import fnmatch
from pathlib import Path
from typing import Optional
import yaml

from .types import Policy, ShellPolicy, FilesystemPolicy, NetworkPolicy


def load_policy(policy_path: str) -> Policy:
    """Load and validate a policy from a YAML file."""
    full_path = Path(policy_path).resolve()
    
    if not full_path.exists():
        raise FileNotFoundError(f"Policy file not found: {full_path}")
    
    with open(full_path, "r") as f:
        policy = yaml.safe_load(f)
    
    validate_policy(policy)
    return policy


def validate_policy(policy: Policy) -> None:
    """Validate a policy structure."""
    if not policy.get("version") or policy["version"] != 1:
        raise ValueError("Invalid policy version. Expected: 1")
    if not policy.get("name"):
        raise ValueError("Policy must have a name")
    if not policy.get("shell"):
        raise ValueError("Policy must define shell rules")
    if not policy.get("filesystem"):
        raise ValueError("Policy must define filesystem rules")
    if not policy.get("network"):
        raise ValueError("Policy must define network rules")


class PolicyEngine:
    """Evaluates actions against security policies."""
    
    def __init__(self, policy: Policy):
        self.policy = policy
    
    def check_shell_command(self, command: str) -> dict:
        """Check if a shell command is allowed.
        
        Returns:
            dict with keys: allowed, requires_approval, rule
        """
        normalized = command.strip()
        
        # Check blocked first (highest priority)
        for pattern in self.policy["shell"]["blocked"]:
            if self._match_glob(normalized, pattern):
                return {"allowed": False, "requires_approval": False, "rule": f"blocked:{pattern}"}
        
        # Check if requires approval
        for pattern in self.policy["shell"]["require_approval"]:
            if self._match_glob(normalized, pattern):
                return {"allowed": False, "requires_approval": True, "rule": f"approval:{pattern}"}
        
        # Check allowed (in allowlist mode)
        if self.policy["shell"]["mode"] == "allowlist":
            for pattern in self.policy["shell"]["allowed"]:
                if self._match_glob(normalized, pattern):
                    return {"allowed": True, "requires_approval": False, "rule": f"allowed:{pattern}"}
            # Not in allowlist = denied
            return {"allowed": False, "requires_approval": False, "rule": "not_in_allowlist"}
        
        # Blocklist mode: allow unless blocked
        return {"allowed": True, "requires_approval": False, "rule": "blocklist_default_allow"}
    
    def check_file_read(self, file_path: str) -> dict:
        """Check if file read is allowed.
        
        Returns:
            dict with keys: allowed, rule
        """
        normalized = self._normalize_path(file_path)
        
        # Check blocked first
        for pattern in self.policy["filesystem"]["blocked"]:
            if self._match_glob(normalized, self._normalize_path(pattern)):
                return {"allowed": False, "rule": f"blocked:{pattern}"}
        
        # Check read permissions
        for pattern in self.policy["filesystem"]["read"]:
            if self._match_glob(normalized, self._normalize_path(pattern)):
                return {"allowed": True, "rule": f"read:{pattern}"}
        
        return {"allowed": False, "rule": "no_read_permission"}
    
    def check_file_write(self, file_path: str) -> dict:
        """Check if file write is allowed.
        
        Returns:
            dict with keys: allowed, rule
        """
        normalized = self._normalize_path(file_path)
        
        # Check blocked first
        for pattern in self.policy["filesystem"]["blocked"]:
            if self._match_glob(normalized, self._normalize_path(pattern)):
                return {"allowed": False, "rule": f"blocked:{pattern}"}
        
        # Check write permissions
        for pattern in self.policy["filesystem"]["write"]:
            if self._match_glob(normalized, self._normalize_path(pattern)):
                return {"allowed": True, "rule": f"write:{pattern}"}
        
        return {"allowed": False, "rule": "no_write_permission"}
    
    def check_network(self, url: str) -> dict:
        """Check if network request is allowed.
        
        Returns:
            dict with keys: allowed, rule
        """
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            hostname = parsed.hostname or ""
        except Exception:
            return {"allowed": False, "rule": "invalid_url"}
        
        if not hostname:
            return {"allowed": False, "rule": "invalid_url"}
        
        # Check blocked patterns first
        for pattern in self.policy["network"].get("blocked_patterns", []):
            if self._match_glob(hostname, pattern) or self._match_glob(url, pattern):
                return {"allowed": False, "rule": f"blocked_pattern:{pattern}"}
        
        # Check blocked domains
        for domain in self.policy["network"]["blocked_domains"]:
            if self._match_domain(hostname, domain):
                return {"allowed": False, "rule": f"blocked_domain:{domain}"}
        
        # In allowlist mode, check if domain is allowed
        if self.policy["network"]["mode"] == "allowlist":
            for domain in self.policy["network"]["allowed_domains"]:
                if self._match_domain(hostname, domain):
                    return {"allowed": True, "rule": f"allowed_domain:{domain}"}
            return {"allowed": False, "rule": "not_in_allowlist"}
        
        # Blocklist mode: allow by default
        return {"allowed": True, "rule": "blocklist_default_allow"}
    
    def _match_glob(self, text: str, pattern: str) -> bool:
        """Glob-style pattern matching."""
        # Convert glob to regex
        regex_pattern = pattern
        # Escape special regex chars except * and ?
        regex_pattern = re.sub(r'([.+^${}()|[\]\\])', r'\\\1', regex_pattern)
        # Handle ** (globstar) - matches everything including /
        regex_pattern = regex_pattern.replace("**", "{{GLOBSTAR}}")
        # Handle * - matches anything except /
        regex_pattern = regex_pattern.replace("*", "[^/]*")
        # Handle ? - matches single char
        regex_pattern = regex_pattern.replace("?", ".")
        # Restore globstar
        regex_pattern = regex_pattern.replace("{{GLOBSTAR}}", ".*")
        
        regex = re.compile(f"^{regex_pattern}$", re.IGNORECASE)
        return bool(regex.match(text))
    
    def _match_domain(self, hostname: str, pattern: str) -> bool:
        """Domain matching (handles wildcards like *.example.com)."""
        if pattern.startswith("*."):
            suffix = pattern[2:]
            return hostname == suffix or hostname.endswith("." + suffix)
        return hostname == pattern
    
    def _normalize_path(self, file_path: str) -> str:
        """Normalize file path (expand ~, resolve relative)."""
        normalized = file_path
        
        # Expand home directory
        if normalized.startswith("~/"):
            normalized = os.path.join(os.path.expanduser("~"), normalized[2:])
        
        # Handle ./ for current directory patterns
        if normalized.startswith("./"):
            normalized = os.path.join(os.getcwd(), normalized[2:])
        
        return os.path.normpath(normalized)
