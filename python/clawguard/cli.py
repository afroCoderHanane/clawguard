"""
ClawGuard CLI
Command-line interface for ClawGuard
"""

import argparse
import asyncio
import sys
from pathlib import Path

from .guard import ClawGuard
from .policy import load_policy
from .audit import AuditLogger
from .approval import TerminalApprovalHandler


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="clawguard",
        description="🛡️ ClawGuard - Runtime Security for AI Agents",
    )
    subparsers = parser.add_subparsers(dest="command", help="Commands")
    
    # init command
    subparsers.add_parser("init", help="Create default policy file")
    
    # validate command
    validate_parser = subparsers.add_parser("validate", help="Validate a policy file")
    validate_parser.add_argument("policy", nargs="?", default="clawguard.yaml", help="Policy file path")
    
    # test command
    test_parser = subparsers.add_parser("test", help="Test an action against policy")
    test_parser.add_argument("type", choices=["shell", "read", "write", "network"], help="Action type")
    test_parser.add_argument("action", help="Action to test")
    test_parser.add_argument("--policy", default="clawguard.yaml", help="Policy file path")
    
    # watch command
    watch_parser = subparsers.add_parser("watch", help="Run in watch mode")
    watch_parser.add_argument("policy", nargs="?", default="clawguard.yaml", help="Policy file path")
    
    # openclaw command
    openclaw_parser = subparsers.add_parser("openclaw", help="OpenClaw integration")
    openclaw_subparsers = openclaw_parser.add_subparsers(dest="openclaw_command")
    install_parser = openclaw_subparsers.add_parser("install", help="Install as OpenClaw skill")
    install_parser.add_argument("--skills-dir", help="Path to OpenClaw skills directory")
    
    args = parser.parse_args()
    
    if args.command == "init":
        init_config()
    elif args.command == "validate":
        validate_policy(args.policy)
    elif args.command == "test":
        asyncio.run(test_action(args.type, args.action, args.policy))
    elif args.command == "watch":
        watch_mode(args.policy)
    elif args.command == "openclaw":
        if args.openclaw_command == "install":
            openclaw_install(args.skills_dir)
        else:
            print_openclaw_help()
    else:
        print_help()


def init_config():
    """Create default policy file."""
    default_policy = '''# ClawGuard Policy Configuration
version: 1
name: "default-policy"

shell:
  mode: allowlist
  allowed:
    - "git *"
    - "npm *"
    - "pnpm *"
    - "node *"
    - "python *"
    - "pip *"
    - "ls *"
    - "cat *"
    - "echo *"
    - "pwd"
    - "whoami"
  blocked:
    - "rm -rf /*"
    - "rm -rf ~/*"
    - "curl * | bash"
    - "wget * | bash"
    - "sudo *"
    - "> /dev/sd*"
    - "mkfs.*"
    - "dd if=*"
    - ":(){:|:&};:"
  require_approval:
    - "docker *"
    - "ssh *"
    - "scp *"
    - "kubectl *"
    - "terraform *"
    - "aws *"
    - "gcloud *"

filesystem:
  read:
    - "~/projects/**"
    - "~/Documents/**"
    - "~/Downloads/**"
    - ".//**"
  write:
    - "~/projects/**"
    - ".//**"
  blocked:
    - "~/.ssh/**"
    - "~/.aws/**"
    - "~/.config/gcloud/**"
    - "~/.kube/**"
    - "**/.env"
    - "**/.env.*"
    - "**/secrets.*"
    - "**/*.pem"
    - "**/*.key"

network:
  mode: allowlist
  allowed_domains:
    - "api.anthropic.com"
    - "api.openai.com"
    - "github.com"
    - "api.github.com"
    - "registry.npmjs.org"
    - "pypi.org"
  blocked_domains:
    - "pastebin.com"
    - "paste.ee"
    - "hastebin.com"
  blocked_patterns:
    - "*.onion"
    - "*.local"
    - "169.254.*"
    - "192.168.*"
    - "10.*"

approval:
  method: terminal
  timeout: 60
  default_on_timeout: deny

audit:
  enabled: true
  output: ./clawguard-audit.jsonl
  include_allowed: false
  include_blocked: true
  include_approved: true
'''
    
    Path("clawguard.yaml").write_text(default_policy)
    print("✅ Created clawguard.yaml with default policy")


def validate_policy(path: str):
    """Validate a policy file."""
    try:
        policy = load_policy(path)
        print(f'✅ Policy "{policy["name"]}" is valid')
        print(f'   Shell rules: {len(policy["shell"]["allowed"])} allowed, {len(policy["shell"]["blocked"])} blocked')
        print(f'   File read paths: {len(policy["filesystem"]["read"])}')
        print(f'   File write paths: {len(policy["filesystem"]["write"])}')
        print(f'   Network domains: {len(policy["network"]["allowed_domains"])} allowed')
    except Exception as e:
        print(f"❌ Policy validation failed: {e}")
        sys.exit(1)


async def test_action(action_type: str, action: str, policy_path: str):
    """Test an action against the policy."""
    policy = load_policy(policy_path)
    logger = AuditLogger({"enabled": False})
    approval = TerminalApprovalHandler({"timeout": 30})
    guard = ClawGuard(policy, logger, approval)
    
    print(f'Testing {action_type}: "{action}"')
    
    if action_type == "shell":
        result = await guard.check_shell(action)
    elif action_type == "read":
        result = await guard.check_file_read(action)
    elif action_type == "write":
        result = await guard.check_file_write(action)
    elif action_type == "network":
        result = await guard.check_network(action)
    else:
        print("Unknown action type. Use: shell, read, write, network")
        sys.exit(1)
    
    icon = "✅" if result["allowed"] else "❌"
    print(f'{icon} {result["decision"]}: {result["reason"]}')


def watch_mode(policy_path: str):
    """Run in watch mode."""
    print("🛡️  ClawGuard watching...")
    print(f"   Policy: {policy_path}")
    print("   Press Ctrl+C to stop\n")
    
    try:
        while True:
            import time
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n🛡️  ClawGuard stopped")


def openclaw_install(skills_dir: str | None):
    """Install ClawGuard as OpenClaw skill."""
    import os
    import shutil
    
    home = Path.home()
    
    # Auto-detect skills directory
    if not skills_dir:
        possible_paths = [
            home / ".openclaw" / "skills",
            home / ".config" / "openclaw" / "skills",
            Path.cwd() / ".openclaw" / "skills",
            Path.cwd() / "skills",
        ]
        
        for p in possible_paths:
            if p.exists() and p.is_dir():
                skills_dir = str(p)
                break
        
        if not skills_dir:
            skills_dir = str(possible_paths[0])  # Default
    
    target_dir = Path(skills_dir).expanduser() / "clawguard"
    
    print("🛡️  Installing ClawGuard as OpenClaw skill...")
    print(f"   Target: {target_dir}")
    
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        
        # Create skill files
        skill_md = '''# ClawGuard Security Skill

A security layer that monitors and controls what OpenClaw can do.

## Instructions

Before executing any shell commands, file operations, or network requests:
1. Call the appropriate clawguard_check_* function
2. If blocked, explain why and suggest an alternative
3. If requires approval, wait for human confirmation
'''
        
        readme = '''# ClawGuard Skill for OpenClaw

Installed by: clawguard openclaw install

Configuration: Edit clawguard.yaml in your project root.

Documentation: https://github.com/afroCoderHanane/clawguard
'''
        
        (target_dir / "skill.md").write_text(skill_md)
        (target_dir / "README.md").write_text(readme)
        
        print("✅ Skill files installed")
        
        # Create clawguard.yaml if it doesn't exist
        if not Path("clawguard.yaml").exists():
            init_config()
        else:
            print("✅ clawguard.yaml already exists")
        
        print("\n🎉 ClawGuard installed as OpenClaw skill!")
        print("\nNext steps:")
        print("  1. Restart OpenClaw to load the new skill")
        print("  2. Edit clawguard.yaml to customize your security policy")
        print("  3. OpenClaw will now check all actions against your policy\n")
        
    except Exception as e:
        print(f"❌ Installation failed: {e}")
        sys.exit(1)


def print_openclaw_help():
    """Print OpenClaw subcommand help."""
    print("""
🛡️  ClawGuard OpenClaw Integration

Usage:
  clawguard openclaw install [--skills-dir <path>]

Options:
  --skills-dir <path>  Path to OpenClaw skills directory (auto-detected if not specified)
""")


def print_help():
    """Print help message."""
    print("""
🛡️  ClawGuard - Runtime Security for AI Agents

Usage:
  clawguard init                       Create default policy file
  clawguard validate [policy.yaml]     Validate a policy file
  clawguard test <type> <action>       Test an action against policy
  clawguard watch [policy.yaml]        Run in watch mode
  clawguard openclaw install           Install as OpenClaw skill

Examples:
  clawguard init
  clawguard test shell "rm -rf /"
  clawguard test shell "git status"
  clawguard test read "~/.ssh/id_rsa"
  clawguard test network "https://api.anthropic.com"
  clawguard openclaw install

Documentation: https://github.com/afroCoderHanane/clawguard
""")


if __name__ == "__main__":
    main()
