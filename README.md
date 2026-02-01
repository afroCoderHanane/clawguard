# 🛡️ ClawGuard

**Runtime Security for AI Agents**

ClawGuard is a security layer that monitors and controls what AI agents can do. Think of it as a firewall for your AI assistant—it intercepts shell commands, file operations, and network requests, enforcing security policies before actions execute.

Built specifically for [OpenClaw](https://github.com/openclaw) (formerly ClawdBot) and compatible with any AI agent framework.

[![npm version](https://badge.fury.io/js/clawguard.svg)](https://www.npmjs.com/package/clawguard)
[![PyPI version](https://badge.fury.io/py/clawguard.svg)](https://pypi.org/project/clawguard/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

---

## Table of Contents

- [Why ClawGuard?](#why-clawguard)
- [Features](#features)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Policy Configuration](#policy-configuration)
- [Integration with OpenClaw](#integration-with-openclaw)
- [Programmatic API](#programmatic-api)
- [Approval Methods](#approval-methods)
- [Audit Logging](#audit-logging)
- [CLI Reference](#cli-reference)
- [Architecture](#architecture)
- [Security Philosophy](#security-philosophy)
- [Roadmap](#roadmap)
- [Contributing](#contributing)

---

## Why ClawGuard?

AI agents like OpenClaw have unprecedented access to your system—shell, files, network, browser. This power comes with significant security risks:

| Risk | Description | ClawGuard Solution |
|------|-------------|-------------------|
| **Prompt Injection** | Malicious prompts trick the agent into running dangerous commands | Command allowlisting with glob patterns |
| **Accidental Damage** | Misunderstood instructions lead to destructive operations | Explicit blocklist for dangerous patterns |
| **Credential Exposure** | Agent reads sensitive files like SSH keys or AWS credentials | File path restrictions and blocked patterns |
| **Data Exfiltration** | Unauthorized data sent to external servers | Network domain allowlisting |
| **Privilege Escalation** | Agent attempts to gain elevated privileges | Human-in-the-loop approval for sensitive actions |

**ClawGuard puts you back in control.** Every action is checked against your policy before execution, with optional human approval for sensitive operations.

---

## Features

### Core Security Controls

| Feature | Description |
|---------|-------------|
| 🚫 **Command Filtering** | Allow/block shell commands with glob patterns (`git *`, `rm -rf **`) |
| 📁 **File Access Control** | Restrict read/write operations to specific paths and patterns |
| 🌐 **Network Allowlisting** | Control which domains and IPs agents can access |
| 👤 **Human-in-the-Loop** | Require approval for sensitive actions via terminal, Slack, or webhooks |
| 📋 **Audit Logging** | Full JSONL trail of every action and decision |
| ⏰ **Timeout Protection** | Configurable timeouts with fail-closed defaults |

### Integration Options

| Feature | Description |
|---------|-------------|
| 🔌 **OpenClaw Integration** | Drop-in security layer with wrapper functions |
| 🐍 **Python SDK** | Full async Python implementation |
| 📦 **Node.js SDK** | TypeScript/JavaScript library |
| 💻 **CLI Tool** | Command-line testing and policy validation |
| 🔧 **Middleware Pattern** | Skill middleware for agent frameworks |

---

## Installation

### Node.js / TypeScript

```bash
# Global installation (for CLI)
npm install -g clawguard

# Project installation
npm install clawguard
```

### Python

```bash
# Install from PyPI
pip install clawguard

# Or with a virtual environment
python -m venv .venv && source .venv/bin/activate
pip install clawguard
```

### Requirements

- **Node.js**: >= 18.0.0
- **Python**: >= 3.9

---

## Quick Start

### 1. Initialize a Policy

```bash
clawguard init
```

This creates `clawguard.yaml` with secure defaults:
- Common dev tools allowed (git, npm, node)
- Dangerous commands blocked (rm -rf, sudo, curl | bash)
- Sensitive files protected (~/.ssh, ~/.aws, .env)
- Network restricted to trusted domains

### 2. Test Your Policy

```bash
# Test allowed commands
clawguard test shell "git status"        # ✅ Allowed
clawguard test shell "npm install"       # ✅ Allowed

# Test blocked commands
clawguard test shell "rm -rf /"          # ❌ Blocked
clawguard test shell "sudo apt install"  # ❌ Blocked

# Test approval-required commands
clawguard test shell "docker run nginx"  # 👤 Requires approval

# Test file access
clawguard test read "~/.ssh/id_rsa"      # ❌ Blocked
clawguard test read "./README.md"        # ✅ Allowed

# Test network access
clawguard test network "https://api.anthropic.com"  # ✅ Allowed
clawguard test network "https://evil.com"           # ❌ Blocked
```

### 3. Install as OpenClaw Skill (Automatic)

```bash
clawguard openclaw install
```

This automatically:
- Detects your OpenClaw skills directory
- Copies the ClawGuard skill files
- Creates `clawguard.yaml` if it doesn't exist

After installation, restart OpenClaw and all actions will be checked against your security policy.

For manual integration or custom setups, see [Integration with OpenClaw](#integration-with-openclaw).

---

## Policy Configuration

ClawGuard policies are defined in YAML. Here's a complete example:

```yaml
version: 1
name: "production-policy"

# ═══════════════════════════════════════════════════════════════
# SHELL COMMAND CONTROL
# ═══════════════════════════════════════════════════════════════
shell:
  mode: allowlist  # 'allowlist' (deny by default) or 'blocklist' (allow by default)
  
  # Commands that are always allowed
  allowed:
    - "git *"           # All git commands
    - "npm *"           # All npm commands
    - "node *"          # Run node scripts
    - "python *"        # Run python scripts
    - "ls *"            # List files
    - "cat *"           # View files
    - "echo *"          # Print output
    - "pwd"             # Current directory
    - "whoami"          # Current user
  
  # Commands that are always blocked (takes precedence over allowed)
  blocked:
    - "rm -rf **"       # Recursive force delete
    - "sudo **"         # Privilege escalation
    - "su **"           # Switch user
    - "curl ** | bash"  # Piped execution
    - "wget ** | bash"  # Piped execution
    - "> /dev/sd*"      # Direct disk writes
    - "mkfs.**"         # Format filesystem
    - "dd if=**"        # Low-level disk operations
    - ":(){:|:&};:"     # Fork bomb
  
  # Commands that require human approval before execution
  require_approval:
    - "docker **"       # Container operations
    - "ssh **"          # Remote connections
    - "scp **"          # Secure copy
    - "kubectl **"      # Kubernetes
    - "terraform **"    # Infrastructure as code
    - "aws **"          # AWS CLI
    - "gcloud **"       # Google Cloud CLI

# ═══════════════════════════════════════════════════════════════
# FILESYSTEM ACCESS CONTROL
# ═══════════════════════════════════════════════════════════════
filesystem:
  # Paths the agent can read from
  read:
    - "~/projects/**"     # All project files
    - "~/Documents/**"    # Documents
    - "~/Downloads/**"    # Downloads
    - ".//**"             # Current directory and subdirectories
  
  # Paths the agent can write to
  write:
    - "~/projects/**"     # Project files
    - ".//**"             # Current directory
  
  # Paths that are always blocked (takes precedence)
  blocked:
    - "~/.ssh/**"         # SSH keys
    - "~/.aws/**"         # AWS credentials
    - "~/.config/gcloud/**"  # GCloud credentials
    - "~/.kube/**"        # Kubernetes config
    - "**/.env"           # Environment files
    - "**/.env.*"         # Environment variants
    - "**/secrets.*"      # Secret files
    - "**/*.pem"          # Certificates
    - "**/*.key"          # Private keys

# ═══════════════════════════════════════════════════════════════
# NETWORK ACCESS CONTROL
# ═══════════════════════════════════════════════════════════════
network:
  mode: allowlist  # 'allowlist' or 'blocklist'
  
  # Domains the agent can access
  allowed_domains:
    - "api.anthropic.com"   # Claude API
    - "api.openai.com"      # OpenAI API
    - "github.com"          # GitHub
    - "api.github.com"      # GitHub API
    - "registry.npmjs.org"  # npm registry
    - "pypi.org"            # Python packages
  
  # Domains that are always blocked
  blocked_domains:
    - "pastebin.com"        # Paste sites
    - "paste.ee"
    - "hastebin.com"
  
  # URL patterns that are blocked
  blocked_patterns:
    - "*.onion"             # Tor hidden services
    - "*.local"             # Local network
    - "169.254.*"           # Link-local
    - "192.168.*"           # Private networks
    - "10.*"                # Private networks
    - "172.16.*"            # Private networks

# ═══════════════════════════════════════════════════════════════
# HUMAN APPROVAL SETTINGS
# ═══════════════════════════════════════════════════════════════
approval:
  method: terminal        # 'terminal', 'slack', or 'webhook'
  timeout: 60             # Seconds to wait for approval
  default_on_timeout: deny  # 'deny' or 'allow' when timeout
  
  # Slack configuration (if method: slack)
  # slack_channel: "#security-approvals"
  # webhook_url: "https://hooks.slack.com/..."
  
  # Webhook configuration (if method: webhook)
  # webhook_url: "https://your-server.com/approve"

# ═══════════════════════════════════════════════════════════════
# AUDIT LOGGING
# ═══════════════════════════════════════════════════════════════
audit:
  enabled: true
  output: ./clawguard-audit.jsonl
  include_allowed: false    # Log allowed actions
  include_blocked: true     # Log blocked actions
  include_approved: true    # Log approved actions
```

### Glob Pattern Reference

| Pattern | Matches | Example |
|---------|---------|---------|
| `*` | Any characters except `/` | `git *` matches `git status` |
| `**` | Any characters including `/` | `rm -rf **` matches `rm -rf /home/user` |
| `?` | Single character | `test?.py` matches `test1.py` |
| `~/` | Home directory | `~/.ssh/**` matches `/Users/you/.ssh/id_rsa` |
| `./` | Current directory | `.//**` matches all files in current dir |

---

## Integration with OpenClaw

ClawGuard provides drop-in wrappers for OpenClaw's skill executors.

### TypeScript Integration

```typescript
import { createOpenClawGuard } from 'clawguard/integrations/openclaw';

// Initialize ClawGuard
const clawguard = await createOpenClawGuard({
  policyPath: './clawguard.yaml',
  strict: false,  // If true, throws on block. If false, returns error object.
  onBlock: (result) => {
    console.log(`🛡️ Blocked: ${result.action}`);
    console.log(`   Reason: ${result.reason}`);
  },
  onApproval: (result) => {
    console.log(`✅ Approved: ${result.action}`);
  },
});

// Wrap OpenClaw's executors
const secureBash = clawguard.wrapBash(openclawBash);
const secureReadFile = clawguard.wrapFileRead(openclawReadFile);
const secureWriteFile = clawguard.wrapFileWrite(openclawWriteFile);
const secureFetch = clawguard.wrapFetch(openclawFetch);

// Use the secured executors
const result = await secureBash('git status');

// If blocked (with strict: false), result contains error info
if (result.error) {
  console.log('Action was blocked:', result.message);
  console.log('ClawGuard result:', result.clawguard);
}
```

### Python Integration

```python
import asyncio
from clawguard.integrations import create_openclaw_guard

async def main():
    # Initialize ClawGuard
    clawguard = await create_openclaw_guard(
        policy_path='./clawguard.yaml',
        strict=False,  # Return error dict instead of raising
        on_block=lambda r: print(f"🛡️ Blocked: {r['action']} - {r['reason']}"),
    )
    
    # Wrap your executors
    secure_bash = clawguard['wrap_bash'](original_bash)
    secure_read = clawguard['wrap_file_read'](original_read)
    secure_write = clawguard['wrap_file_write'](original_write)
    secure_fetch = clawguard['wrap_fetch'](original_fetch)
    
    # Use secured executors
    result = await secure_bash('git status')
    
    if isinstance(result, dict) and result.get('error'):
        print(f"Blocked: {result['message']}")

asyncio.run(main())
```

### Skill Middleware Pattern

For agent frameworks with skill pipelines:

```typescript
// Add ClawGuard as middleware
const clawguard = await createOpenClawGuard({ policyPath: './clawguard.yaml' });

agent.use(async (skillName, action, params, next) => {
  const result = await clawguard.skillMiddleware(skillName, action, params, next);
  
  if (result.blocked) {
    return { 
      error: true, 
      message: `Security policy blocked: ${result.reason}` 
    };
  }
  
  return result;
});
```

---

## Programmatic API

### TypeScript API

```typescript
import { 
  ClawGuard, 
  loadPolicy, 
  AuditLogger, 
  TerminalApprovalHandler,
  WebhookApprovalHandler,
  ClawGuardError,
} from 'clawguard';

// Load policy from YAML
const policy = await loadPolicy('./clawguard.yaml');

// Configure audit logging
const logger = new AuditLogger({ 
  enabled: true,
  output: './audit.jsonl',
  include_allowed: false,
  include_blocked: true,
  include_approved: true,
  console_output: true,  // Also log to console
});

// Configure approval handler
const approval = new TerminalApprovalHandler({ timeout: 60 });
// Or use webhook: 
// const approval = new WebhookApprovalHandler({ webhook_url: '...', timeout: 60 });

// Create the guard
const guard = new ClawGuard(policy, logger, approval);

// Check individual actions
const shellResult = await guard.checkShell('docker run nginx');
const fileResult = await guard.checkFileRead('/etc/passwd');
const networkResult = await guard.checkNetwork('https://api.example.com');

// Result structure
interface CheckResult {
  allowed: boolean;
  decision: 'allow' | 'deny' | 'approve' | 'timeout';
  reason: string;
  action_type: 'shell' | 'file_read' | 'file_write' | 'network';
  action: string;
  timestamp: Date;
  policy_rule?: string;
  approval_id?: string;
}

// Create guarded executors
const executors = guard.createGuardedExecutors({
  shell: async (cmd) => exec(cmd),
  readFile: async (path) => fs.readFile(path),
  writeFile: async (path, content) => fs.writeFile(path, content),
  fetch: async (url, opts) => fetch(url, opts),
});

// Use guarded executors (throws ClawGuardError if blocked)
try {
  await executors.shell('rm -rf /');
} catch (err) {
  if (err instanceof ClawGuardError) {
    console.log(`Blocked: ${err.action} - ${err.reason}`);
  }
}
```

### Python API

```python
import asyncio
from clawguard import (
    ClawGuard,
    load_policy,
    AuditLogger,
    TerminalApprovalHandler,
    WebhookApprovalHandler,
    ClawGuardError,
)

async def main():
    # Load policy
    policy = load_policy('./clawguard.yaml')
    
    # Configure components
    logger = AuditLogger({
        'enabled': True,
        'output': './audit.jsonl',
        'include_blocked': True,
        'console_output': True,
    })
    
    approval = TerminalApprovalHandler({'timeout': 60})
    
    # Create guard
    guard = ClawGuard(policy, logger, approval)
    
    # Check actions
    shell_result = await guard.check_shell('docker run nginx')
    file_result = await guard.check_file_read('/etc/passwd')
    network_result = await guard.check_network('https://api.example.com')
    
    # Result is a TypedDict
    if not shell_result['allowed']:
        print(f"Blocked: {shell_result['reason']}")
    
    # Create guarded executors
    executors = guard.create_guarded_executors(
        shell=my_shell_function,
        read_file=my_read_function,
        write_file=my_write_function,
        fetch=my_fetch_function,
    )
    
    # Use guarded executors
    try:
        await executors['shell']('rm -rf /')
    except ClawGuardError as e:
        print(f"Blocked: {e.action} - {e.reason}")

asyncio.run(main())
```

---

## Approval Methods

### Terminal Approval (Default)

Interactive CLI prompt for local/development use:

```
============================================================
🛡️  CLAWGUARD APPROVAL REQUIRED
============================================================
Action Type: SHELL
Action:      docker run nginx
Reason:      Command requires approval: approval:docker **
Policy Rule: approval:docker **
Timeout:     60s
============================================================

Approve this action? [y/N]: _
```

### Slack Approval

Send approval requests to Slack with interactive buttons:

```yaml
approval:
  method: slack
  webhook_url: "https://hooks.slack.com/services/..."
  slack_channel: "#security-approvals"
  callback_url: "https://your-server.com/slack/callback"
  timeout: 300  # 5 minutes
```

### Webhook Approval

POST approval requests to your own endpoint:

```yaml
approval:
  method: webhook
  webhook_url: "https://your-server.com/approve"
  timeout: 60
```

Request payload:
```json
{
  "type": "approval_request",
  "id": "cg_1234567890_abc123",
  "action_type": "shell",
  "action": "docker run nginx",
  "reason": "Command requires approval",
  "policy_rule": "approval:docker **",
  "timestamp": "2024-01-15T10:30:00Z",
  "timeout": 60
}
```

Expected response:
```json
{
  "approved": true,
  "approver": "admin@example.com",
  "reason": "Approved for deployment"
}
```

---

## Audit Logging

All decisions are logged in JSONL (JSON Lines) format for easy parsing and analysis.

### Log Format

```json
{"id":"audit_abc123","timestamp":"2024-01-15T10:30:00.000Z","action_type":"shell","action":"rm -rf /","decision":"deny","reason":"Blocked by rule: blocked:rm -rf **","policy_rule":"blocked:rm -rf **"}
{"id":"audit_def456","timestamp":"2024-01-15T10:30:05.000Z","action_type":"shell","action":"docker run nginx","decision":"approve","reason":"Approved by terminal_user","policy_rule":"approval:docker **","approval_id":"cg_1705318205"}
{"id":"audit_ghi789","timestamp":"2024-01-15T10:30:10.000Z","action_type":"network","action":"https://api.anthropic.com","decision":"allow","reason":"Matched rule: allowed_domain:api.anthropic.com","policy_rule":"allowed_domain:api.anthropic.com"}
```

### Querying the Audit Log

```typescript
// Query recent blocked actions
const blocked = await logger.query({
  since: new Date('2024-01-15'),
  decision: 'deny',
  limit: 100,
});

// Generate summary report
const report = await logger.generateReport();
console.log(report);
// {
//   total_entries: 500,
//   by_decision: { allow: 400, deny: 50, approve: 45, timeout: 5 },
//   by_action_type: { shell: 200, file_read: 150, file_write: 50, network: 100 }
// }
```

```python
# Python equivalent
blocked = logger.query(since=datetime(2024, 1, 15), decision='deny', limit=100)
report = logger.generate_report()
```

---

## CLI Reference

```bash
clawguard <command> [options]

Commands:
  init                        Create default clawguard.yaml policy
  validate [path]             Validate policy file syntax
  test <type> <action>        Test an action against the policy
  watch [path]                Run in watch mode (for integration testing)

Examples:
  clawguard init
  clawguard validate ./custom-policy.yaml
  clawguard test shell "git push origin main"
  clawguard test read "~/.ssh/config"
  clawguard test write "~/projects/app/output.txt"
  clawguard test network "https://api.github.com"
  clawguard watch --policy ./clawguard.yaml

Test Types:
  shell     Test a shell command
  read      Test a file read operation
  write     Test a file write operation
  network   Test a network request URL
```

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      AI Agent (OpenClaw)                     │
│  ┌─────────┐  ┌─────────┐  ┌─────────┐  ┌─────────────────┐ │
│  │  Bash   │  │  Read   │  │  Write  │  │  Network Fetch  │ │
│  └────┬────┘  └────┬────┘  └────┬────┘  └────────┬────────┘ │
└───────┼────────────┼───────────┼─────────────────┼──────────┘
        │            │           │                 │
        ▼            ▼           ▼                 ▼
┌─────────────────────────────────────────────────────────────┐
│                        ClawGuard                             │
│  ┌────────────────────────────────────────────────────────┐ │
│  │                    Policy Engine                        │ │
│  │  ┌──────────┐  ┌──────────┐  ┌──────────────────────┐  │ │
│  │  │  Shell   │  │  File    │  │  Network             │  │ │
│  │  │  Rules   │  │  Rules   │  │  Rules               │  │ │
│  │  └──────────┘  └──────────┘  └──────────────────────┘  │ │
│  └────────────────────────────────────────────────────────┘ │
│                              │                               │
│         ┌────────────────────┼────────────────────┐         │
│         ▼                    ▼                    ▼         │
│  ┌─────────────┐      ┌─────────────┐      ┌───────────┐   │
│  │   ALLOW     │      │   APPROVE   │      │   DENY    │   │
│  └─────────────┘      └──────┬──────┘      └───────────┘   │
│                              │                              │
│                              ▼                              │
│                   ┌─────────────────────┐                   │
│                   │  Approval Handler   │                   │
│                   │  Terminal/Slack/    │                   │
│                   │  Webhook            │                   │
│                   └─────────────────────┘                   │
│                              │                              │
│                              ▼                              │
│                   ┌─────────────────────┐                   │
│                   │    Audit Logger     │                   │
│                   │   (JSONL output)    │                   │
│                   └─────────────────────┘                   │
└─────────────────────────────────────────────────────────────┘
```

---

## Security Philosophy

ClawGuard operates on these core principles:

| Principle | Implementation |
|-----------|----------------|
| **Deny by Default** | In `allowlist` mode, anything not explicitly allowed is blocked |
| **Blocked Wins** | Blocked rules take precedence over allowed rules |
| **Human Escalation** | Sensitive operations require explicit human approval |
| **Full Audit Trail** | Every decision is logged for forensic analysis |
| **Fail Closed** | Errors, timeouts, and unknown states result in denial |
| **Defense in Depth** | Multiple layers of protection (shell, file, network) |

---

## Roadmap

### Planned Features

- [ ] **Browser action interception** - Control browser automation
- [ ] **Process spawning controls** - Limit child process creation
- [ ] **Resource usage limits** - CPU, memory, disk quotas
- [ ] **Policy inheritance** - Compose policies from base templates
- [ ] **Real-time policy updates** - Hot-reload without restart
- [ ] **Anomaly detection** - ML-based behavioral analysis
- [ ] **VS Code extension** - Visual policy editor
- [ ] **Dashboard UI** - Web-based monitoring and management
- [ ] **Multi-tenant support** - Per-user/session policies
- [ ] **Encryption at rest** - Encrypted audit logs

---

## Contributing

Contributions are welcome! See our [Contributing Guide](CONTRIBUTING.md) for details.

### Development Setup

```bash
# Clone the repository
git clone https://github.com/afroCoderHanane/clawguard
cd clawguard

# TypeScript/Node.js
npm install
npm test

# Python
cd python
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

### Running Tests

```bash
# TypeScript
npm test              # Run all tests
npm run test:coverage # With coverage

# Python
pytest -v             # Verbose output
pytest --cov         # With coverage
```

---

## License

MIT © ClawGuard Contributors

---

<p align="center">
  <strong>🛡️ Built for the AI agent era 🦞</strong>
  <br>
  <em>Protect your system. Control your agents. Trust but verify.</em>
</p>