#!/usr/bin/env node
/**
 * ClawGuard - Runtime Security for AI Agents
 * A security layer that monitors and controls what AI agents can do
 */

export { ClawGuard } from './guard';
export { PolicyEngine } from './policy';
export { AuditLogger } from './audit';
export { ApprovalHandler } from './approval';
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
  setInterval(() => {}, 1000);
}

function printHelp() {
  console.log(`
🛡️  ClawGuard - Runtime Security for AI Agents

Usage:
  clawguard init                    Create default policy file
  clawguard validate [policy.yaml]  Validate a policy file
  clawguard test <type> <action>    Test an action against policy
  clawguard watch [policy.yaml]     Run in watch mode

Examples:
  clawguard init
  clawguard test shell "rm -rf /"
  clawguard test shell "git status"
  clawguard test read "~/.ssh/id_rsa"
  clawguard test network "https://api.anthropic.com"

Documentation: https://github.com/clawguard/clawguard
`);
}

main().catch(console.error);