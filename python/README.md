# Python README

A pure Python port of ClawGuard - Runtime Security for AI Agents.

## Installation

```bash
pip install clawguard
```

## Quick Start

```python
import asyncio
from clawguard import ClawGuard, load_policy, AuditLogger, TerminalApprovalHandler

async def main():
    # Load policy
    policy = load_policy('./clawguard.yaml')
    
    # Create components
    logger = AuditLogger({'output': './audit.jsonl'})
    approval = TerminalApprovalHandler({'timeout': 30})
    
    # Create guard
    guard = ClawGuard(policy, logger, approval)
    
    # Check actions
    result = await guard.check_shell('git status')
    print(f"Allowed: {result['allowed']}, Reason: {result['reason']}")

asyncio.run(main())
```

## CLI Usage

```bash
clawguard init                      # Create default policy
clawguard validate clawguard.yaml   # Validate policy
clawguard test shell "git status"   # Test a command
```

## OpenClaw Integration

```python
from clawguard.integrations import create_openclaw_guard

guard_config = await create_openclaw_guard(
    policy_path='./clawguard.yaml',
    on_block=lambda r: print(f"Blocked: {r['action']}"),
)

# Wrap OpenClaw's executors
secure_bash = guard_config['wrap_bash'](original_bash)
secure_read = guard_config['wrap_file_read'](original_read)
```
