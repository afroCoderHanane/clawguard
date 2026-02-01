# ClawGuard Skill for OpenClaw

This skill adds security guardrails to your OpenClaw installation.

## Installation

### Automatic (Recommended)

```bash
# From npm
npm install -g clawguard
clawguard openclaw install

# From pip
pip install clawguard
clawguard openclaw install
```

### Manual

Copy this folder to your OpenClaw skills directory:
```bash
cp -r openclaw-skill ~/.openclaw/skills/clawguard
```

## Configuration

After installation, edit `clawguard.yaml` in your project root to customize security policies.

## How It Works

ClawGuard adds three tool functions that OpenClaw will call before executing sensitive actions:

| Tool | Purpose |
|------|---------|
| `clawguard_check_shell` | Validates shell commands |
| `clawguard_check_file` | Validates file read/write |
| `clawguard_check_network` | Validates network requests |

## Learn More

- [ClawGuard Documentation](https://github.com/afroCoderHanane/clawguard)
- [Policy Configuration](https://github.com/afroCoderHanane/clawguard#policy-configuration)
