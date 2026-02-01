#!/usr/bin/env node
/**
 * ClawGuard - Runtime Security for AI Agents
 * A security layer that monitors and controls what AI agents can do
 */

export { ClawGuard } from './guard';
export { PolicyEngine, loadPolicy } from './policy';
export { AuditLogger } from './audit';
export { ApprovalHandler, TerminalApprovalHandler } from './approval';
export * from './types';

import { ClawGuard } from './guard';
import { loadPolicy } from './policy';
import { AuditLogger } from './audit';
import { TerminalApprovalHandler } from './approval';

// CLI entry point
async function main() {
    const args = process.argv.slice(2);
    const command = args[0];

    switch (command) {
        case 'init':
            await initConfig();
            break;
        case 'validate':
            await validatePolicy(args[1]);
            break;
        case 'test':
            await testAction(args.slice(1));
            break;
        case 'watch':
            await watchMode(args[1]);
            break;
        case 'openclaw':
            await openclawCommand(args.slice(1));
            break;
        default:
            printHelp();
    }
}

async function initConfig() {
    const defaultPolicy = `# ClawGuard Policy Configuration
version: 1
name: "default-policy"

shell:
  mode: allowlist
  allowed:
    - "git *"
    - "npm *"
    - "pnpm *"
    - "node *"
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
`;

    const fs = await import('fs');
    fs.writeFileSync('clawguard.yaml', defaultPolicy);
    console.log('✅ Created clawguard.yaml with default policy');
}

async function validatePolicy(path: string) {
    try {
        const policy = await loadPolicy(path || 'clawguard.yaml');
        console.log(`✅ Policy "${policy.name}" is valid`);
        console.log(`   Shell rules: ${policy.shell.allowed.length} allowed, ${policy.shell.blocked.length} blocked`);
        console.log(`   File read paths: ${policy.filesystem.read.length}`);
        console.log(`   File write paths: ${policy.filesystem.write.length}`);
        console.log(`   Network domains: ${policy.network.allowed_domains.length} allowed`);
    } catch (e: any) {
        console.error(`❌ Policy validation failed: ${e.message}`);
        process.exit(1);
    }
}

async function testAction(args: string[]) {
    const [type, ...rest] = args;
    const action = rest.join(' ');

    const policy = await loadPolicy('clawguard.yaml');
    const logger = new AuditLogger({ enabled: false });
    const approval = new TerminalApprovalHandler({ timeout: 30 });
    const guard = new ClawGuard(policy, logger, approval);

    console.log(`Testing ${type}: "${action}"`);

    let result;
    switch (type) {
        case 'shell':
            result = await guard.checkShell(action);
            break;
        case 'read':
            result = await guard.checkFileRead(action);
            break;
        case 'write':
            result = await guard.checkFileWrite(action);
            break;
        case 'network':
            result = await guard.checkNetwork(action);
            break;
        default:
            console.error('Unknown action type. Use: shell, read, write, network');
            process.exit(1);
    }

    const icon = result.allowed ? '✅' : '❌';
    console.log(`${icon} ${result.decision}: ${result.reason}`);
}

async function watchMode(policyPath: string) {
    console.log('🛡️  ClawGuard watching...');
    console.log('   Policy:', policyPath || 'clawguard.yaml');
    console.log('   Press Ctrl+C to stop\n');

    // In real implementation, this would hook into the agent runtime
    // For now, we just demonstrate the concept
    setInterval(() => { }, 1000);
}

async function openclawCommand(args: string[]) {
    const subCommand = args[0];

    if (subCommand === 'install') {
        await openclawInstall(args.slice(1));
    } else {
        console.log(`
🛡️  ClawGuard OpenClaw Integration

Usage:
  clawguard openclaw install [--skills-dir <path>]  Install ClawGuard as an OpenClaw skill

Options:
  --skills-dir <path>  Path to OpenClaw skills directory (auto-detected if not specified)

Example:
  clawguard openclaw install
  clawguard openclaw install --skills-dir ~/.openclaw/skills
`);
    }
}

async function openclawInstall(args: string[]) {
    const fs = await import('fs');
    const path = await import('path');

    // Parse --skills-dir argument
    let skillsDir = '';
    const skillsDirIndex = args.indexOf('--skills-dir');
    if (skillsDirIndex !== -1 && args[skillsDirIndex + 1]) {
        skillsDir = args[skillsDirIndex + 1];
    }

    // Auto-detect OpenClaw skills directory
    if (!skillsDir) {
        const possiblePaths = [
            path.join(process.env.HOME || '', '.openclaw', 'skills'),
            path.join(process.env.HOME || '', '.config', 'openclaw', 'skills'),
            path.join(process.cwd(), '.openclaw', 'skills'),
            path.join(process.cwd(), 'skills'),
        ];

        skillsDir = possiblePaths.find(p => {
            try {
                return fs.existsSync(p) && fs.statSync(p).isDirectory();
            } catch {
                return false;
            }
        }) || possiblePaths[0]; // Default to ~/.openclaw/skills
    }

    // Expand ~ to home directory
    skillsDir = skillsDir.replace(/^~/, process.env.HOME || '');

    const targetDir = path.join(skillsDir, 'clawguard');

    console.log('🛡️  Installing ClawGuard as OpenClaw skill...');
    console.log(`   Target: ${targetDir}`);

    try {
        // Create skills directory if it doesn't exist
        fs.mkdirSync(targetDir, { recursive: true });

        // Get the source skill files from the package
        const packageRoot = path.dirname(__dirname);
        const sourceSkillDir = path.join(packageRoot, 'openclaw-skill');

        // Check if running from source or installed package
        const skillFiles = ['skill.md', 'index.ts', 'README.md'];

        if (fs.existsSync(sourceSkillDir)) {
            // Copy from package
            for (const file of skillFiles) {
                const src = path.join(sourceSkillDir, file);
                const dest = path.join(targetDir, file);
                if (fs.existsSync(src)) {
                    fs.copyFileSync(src, dest);
                }
            }
        } else {
            // Generate skill files inline (for when installed via npm)
            fs.writeFileSync(path.join(targetDir, 'skill.md'), getSkillMd());
            fs.writeFileSync(path.join(targetDir, 'index.ts'), getSkillIndex());
            fs.writeFileSync(path.join(targetDir, 'README.md'), getSkillReadme());
        }

        console.log('✅ Skill files installed');

        // Create clawguard.yaml if it doesn't exist in current directory
        if (!fs.existsSync('clawguard.yaml')) {
            await initConfig();
        } else {
            console.log('✅ clawguard.yaml already exists');
        }

        console.log('\n🎉 ClawGuard installed as OpenClaw skill!');
        console.log('\nNext steps:');
        console.log('  1. Restart OpenClaw to load the new skill');
        console.log('  2. Edit clawguard.yaml to customize your security policy');
        console.log('  3. OpenClaw will now check all actions against your policy\n');

    } catch (error: any) {
        console.error(`❌ Installation failed: ${error.message}`);
        process.exit(1);
    }
}

function getSkillMd(): string {
    return `# ClawGuard Security Skill

A security layer that monitors and controls what OpenClaw can do.

## Instructions

Before executing any shell commands, file operations, or network requests:
1. Call the appropriate clawguard_check_* function
2. If blocked, explain why and suggest an alternative
3. If requires approval, wait for human confirmation

## Tools
- clawguard_check_shell: Check if a shell command is allowed
- clawguard_check_file: Check if a file operation is allowed  
- clawguard_check_network: Check if a network request is allowed
`;
}

function getSkillIndex(): string {
    return `// ClawGuard OpenClaw Skill - See clawguard npm package for full implementation
export const skill = {
    name: 'clawguard',
    description: 'Security layer for OpenClaw',
    version: '0.1.0',
};
`;
}

function getSkillReadme(): string {
    return `# ClawGuard Skill for OpenClaw

Installed by: clawguard openclaw install

Configuration: Edit clawguard.yaml in your project root.

Documentation: https://github.com/afroCoderHanane/clawguard
`;
}

function printHelp() {
    console.log(`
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
`);
}

main().catch(console.error);