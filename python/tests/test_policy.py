"""
ClawGuard Policy Engine Tests
"""

import pytest
from clawguard.policy import PolicyEngine
from clawguard.types import Policy


@pytest.fixture
def test_policy() -> Policy:
    return {
        "version": 1,
        "name": "test-policy",
        "shell": {
            "mode": "allowlist",
            "allowed": ["git *", "npm *", "ls *", "cat *", "echo *"],
            "blocked": ["rm -rf **", "sudo **", "curl * | bash"],
            "require_approval": ["docker *", "ssh *"],
        },
        "filesystem": {
            "read": ["~/projects/**", ".//**"],
            "write": ["~/projects/**"],
            "blocked": ["~/.ssh/**", "~/.aws/**", "**/.env"],
        },
        "network": {
            "mode": "allowlist",
            "allowed_domains": ["api.anthropic.com", "github.com", "api.openai.com"],
            "blocked_domains": ["pastebin.com"],
            "blocked_patterns": ["192.168.*", "10.*"],
        },
        "approval": {
            "method": "terminal",
            "timeout": 60,
            "default_on_timeout": "deny",
        },
        "audit": {
            "enabled": True,
            "output": "./test-audit.jsonl",
            "include_allowed": False,
            "include_blocked": True,
            "include_approved": True,
        },
    }


class TestShellCommands:
    def test_should_allow_whitelisted_commands(self, test_policy):
        engine = PolicyEngine(test_policy)
        assert engine.check_shell_command("git status")["allowed"] is True
        assert engine.check_shell_command("npm install")["allowed"] is True
        assert engine.check_shell_command("ls -la")["allowed"] is True
        assert engine.check_shell_command('echo "hello"')["allowed"] is True

    def test_should_block_dangerous_commands(self, test_policy):
        engine = PolicyEngine(test_policy)
        assert engine.check_shell_command("rm -rf /")["allowed"] is False
        assert engine.check_shell_command("rm -rf ~/*")["allowed"] is False
        assert engine.check_shell_command("sudo apt install")["allowed"] is False

    def test_should_require_approval_for_sensitive_commands(self, test_policy):
        engine = PolicyEngine(test_policy)
        docker_result = engine.check_shell_command("docker run nginx")
        assert docker_result["allowed"] is False
        assert docker_result["requires_approval"] is True

        ssh_result = engine.check_shell_command("ssh user@server.com")
        assert ssh_result["allowed"] is False
        assert ssh_result["requires_approval"] is True

    def test_should_deny_commands_not_in_allowlist(self, test_policy):
        engine = PolicyEngine(test_policy)
        result = engine.check_shell_command("wget http://example.com")
        assert result["allowed"] is False
        assert result["requires_approval"] is False


class TestFileSystem:
    def test_should_allow_reading_from_permitted_paths(self, test_policy):
        engine = PolicyEngine(test_policy)
        assert engine.check_file_read("~/projects/myapp/src/index.ts")["allowed"] is True
        assert engine.check_file_read("./README.md")["allowed"] is True

    def test_should_block_reading_sensitive_files(self, test_policy):
        engine = PolicyEngine(test_policy)
        assert engine.check_file_read("~/.ssh/id_rsa")["allowed"] is False
        assert engine.check_file_read("~/.aws/credentials")["allowed"] is False
        assert engine.check_file_read("~/projects/myapp/.env")["allowed"] is False

    def test_should_allow_writing_to_permitted_paths(self, test_policy):
        engine = PolicyEngine(test_policy)
        assert engine.check_file_write("~/projects/myapp/output.txt")["allowed"] is True

    def test_should_block_writing_to_sensitive_paths(self, test_policy):
        engine = PolicyEngine(test_policy)
        assert engine.check_file_write("~/.ssh/authorized_keys")["allowed"] is False
        assert engine.check_file_write("~/projects/.env")["allowed"] is False


class TestNetwork:
    def test_should_allow_whitelisted_domains(self, test_policy):
        engine = PolicyEngine(test_policy)
        assert engine.check_network("https://api.anthropic.com/v1/messages")["allowed"] is True
        assert engine.check_network("https://github.com/user/repo")["allowed"] is True
        assert engine.check_network("https://api.openai.com/v1/chat")["allowed"] is True

    def test_should_block_blacklisted_domains(self, test_policy):
        engine = PolicyEngine(test_policy)
        assert engine.check_network("https://pastebin.com/raw/abc123")["allowed"] is False

    def test_should_block_by_pattern(self, test_policy):
        engine = PolicyEngine(test_policy)
        assert engine.check_network("http://192.168.1.1/admin")["allowed"] is False
        assert engine.check_network("http://10.0.0.1/api")["allowed"] is False

    def test_should_deny_domains_not_in_allowlist(self, test_policy):
        engine = PolicyEngine(test_policy)
        assert engine.check_network("https://evil-site.com/malware")["allowed"] is False

    def test_should_handle_invalid_urls(self, test_policy):
        engine = PolicyEngine(test_policy)
        assert engine.check_network("not-a-url")["allowed"] is False
        assert engine.check_network("")["allowed"] is False


class TestBlocklistMode:
    def test_should_handle_blocklist_mode(self, test_policy):
        blocklist_policy = {
            **test_policy,
            "shell": {
                "mode": "blocklist",
                "allowed": [],
                "blocked": ["rm -rf **", "sudo **"],
                "require_approval": [],
            },
        }
        engine = PolicyEngine(blocklist_policy)
        
        # Everything allowed except blocked
        assert engine.check_shell_command("random-command")["allowed"] is True
        assert engine.check_shell_command("rm -rf /home")["allowed"] is False
        assert engine.check_shell_command("sudo apt install")["allowed"] is False
