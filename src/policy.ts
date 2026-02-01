/**
 * ClawGuard Policy Engine
 * Parses and evaluates security policies
 */

import { Policy, ShellPolicy, FilesystemPolicy, NetworkPolicy } from './types';
import * as fs from 'fs';
import * as path from 'path';
import * as yaml from 'yaml';

export async function loadPolicy(policyPath: string): Promise<Policy> {
  const fullPath = path.resolve(policyPath);
  
  if (!fs.existsSync(fullPath)) {
    throw new Error(`Policy file not found: ${fullPath}`);
  }

  const content = fs.readFileSync(fullPath, 'utf-8');
  const policy = yaml.parse(content) as Policy;
  
  validatePolicy(policy);
  return policy;
}

export function validatePolicy(policy: Policy): void {
  if (!policy.version || policy.version !== 1) {
    throw new Error('Invalid policy version. Expected: 1');
  }
  if (!policy.name) {
    throw new Error('Policy must have a name');
  }
  if (!policy.shell) {
    throw new Error('Policy must define shell rules');
  }
  if (!policy.filesystem) {
    throw new Error('Policy must define filesystem rules');
  }
  if (!policy.network) {
    throw new Error('Policy must define network rules');
  }
}

export class PolicyEngine {
  constructor(private policy: Policy) {}

  // Shell command matching
  checkShellCommand(command: string): { allowed: boolean; requiresApproval: boolean; rule?: string } {
    const normalized = command.trim();

    // Check blocked first (highest priority)
    for (const pattern of this.policy.shell.blocked) {
      if (this.matchGlob(normalized, pattern)) {
        return { allowed: false, requiresApproval: false, rule: `blocked:${pattern}` };
      }
    }

    // Check if requires approval
    for (const pattern of this.policy.shell.require_approval) {
      if (this.matchGlob(normalized, pattern)) {
        return { allowed: false, requiresApproval: true, rule: `approval:${pattern}` };
      }
    }

    // Check allowed (in allowlist mode)
    if (this.policy.shell.mode === 'allowlist') {
      for (const pattern of this.policy.shell.allowed) {
        if (this.matchGlob(normalized, pattern)) {
          return { allowed: true, requiresApproval: false, rule: `allowed:${pattern}` };
        }
      }
      // Not in allowlist = denied
      return { allowed: false, requiresApproval: false, rule: 'not_in_allowlist' };
    }

    // Blocklist mode: allow unless blocked
    return { allowed: true, requiresApproval: false, rule: 'blocklist_default_allow' };
  }

  // File read check
  checkFileRead(filePath: string): { allowed: boolean; rule?: string } {
    const normalized = this.normalizePath(filePath);

    // Check blocked first
    for (const pattern of this.policy.filesystem.blocked) {
      if (this.matchGlob(normalized, this.normalizePath(pattern))) {
        return { allowed: false, rule: `blocked:${pattern}` };
      }
    }

    // Check read permissions
    for (const pattern of this.policy.filesystem.read) {
      if (this.matchGlob(normalized, this.normalizePath(pattern))) {
        return { allowed: true, rule: `read:${pattern}` };
      }
    }

    return { allowed: false, rule: 'no_read_permission' };
  }

  // File write check
  checkFileWrite(filePath: string): { allowed: boolean; rule?: string } {
    const normalized = this.normalizePath(filePath);

    // Check blocked first
    for (const pattern of this.policy.filesystem.blocked) {
      if (this.matchGlob(normalized, this.normalizePath(pattern))) {
        return { allowed: false, rule: `blocked:${pattern}` };
      }
    }

    // Check write permissions
    for (const pattern of this.policy.filesystem.write) {
      if (this.matchGlob(normalized, this.normalizePath(pattern))) {
        return { allowed: true, rule: `write:${pattern}` };
      }
    }

    return { allowed: false, rule: 'no_write_permission' };
  }

  // Network domain check
  checkNetwork(url: string): { allowed: boolean; rule?: string } {
    let hostname: string;
    try {
      hostname = new URL(url).hostname;
    } catch {
      return { allowed: false, rule: 'invalid_url' };
    }

    // Check blocked patterns first
    for (const pattern of this.policy.network.blocked_patterns || []) {
      if (this.matchGlob(hostname, pattern) || this.matchGlob(url, pattern)) {
        return { allowed: false, rule: `blocked_pattern:${pattern}` };
      }
    }

    // Check blocked domains
    for (const domain of this.policy.network.blocked_domains) {
      if (this.matchDomain(hostname, domain)) {
        return { allowed: false, rule: `blocked_domain:${domain}` };
      }
    }

    // In allowlist mode, check if domain is allowed
    if (this.policy.network.mode === 'allowlist') {
      for (const domain of this.policy.network.allowed_domains) {
        if (this.matchDomain(hostname, domain)) {
          return { allowed: true, rule: `allowed_domain:${domain}` };
        }
      }
      return { allowed: false, rule: 'not_in_allowlist' };
    }

    // Blocklist mode: allow by default
    return { allowed: true, rule: 'blocklist_default_allow' };
  }

  // Glob-style pattern matching
  private matchGlob(text: string, pattern: string): boolean {
    // Convert glob to regex
    const regexPattern = pattern
      .replace(/[.+^${}()|[\]\\]/g, '\\$&')  // Escape special chars except * and ?
      .replace(/\*\*/g, '{{GLOBSTAR}}')       // Temp placeholder for **
      .replace(/\*/g, '[^/]*')                // * matches anything except /
      .replace(/\?/g, '.')                    // ? matches single char
      .replace(/{{GLOBSTAR}}/g, '.*');        // ** matches everything including /

    const regex = new RegExp(`^${regexPattern}$`, 'i');
    return regex.test(text);
  }

  // Domain matching (handles wildcards like *.example.com)
  private matchDomain(hostname: string, pattern: string): boolean {
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(2);
      return hostname === suffix || hostname.endsWith('.' + suffix);
    }
    return hostname === pattern;
  }

  // Normalize file path (expand ~, resolve relative)
  private normalizePath(filePath: string): string {
    let normalized = filePath;
    
    // Expand home directory
    if (normalized.startsWith('~/')) {
      normalized = path.join(process.env.HOME || '', normalized.slice(2));
    }
    
    // Handle ./ for current directory patterns
    if (normalized.startsWith('./')) {
      normalized = path.join(process.cwd(), normalized.slice(2));
    }

    return path.normalize(normalized);
  }
}