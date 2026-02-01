/**
 * ClawGuard OpenClaw Integration
 * Drop-in security layer for OpenClaw agents
 */

import { ClawGuard, ClawGuardError } from '../guard';
import { loadPolicy } from '../policy';
import { AuditLogger } from '../audit';
import { createApprovalHandler } from '../approval';
import { Policy, CheckResult } from '../types';

export interface OpenClawIntegrationOptions {
  policyPath?: string;
  policy?: Policy;
  onBlock?: (result: CheckResult) => void;
  onApproval?: (result: CheckResult) => void;
  strict?: boolean; // If true, throws on any block. If false, returns error.
}

/**
 * Creates a ClawGuard instance configured for OpenClaw
 */
export async function createOpenClawGuard(options: OpenClawIntegrationOptions = {}) {
  const policy = options.policy || await loadPolicy(options.policyPath || 'clawguard.yaml');
  
  const logger = new AuditLogger({
    enabled: policy.audit?.enabled ?? true,
    output: policy.audit?.output ?? './clawguard-audit.jsonl',
    include_allowed: policy.audit?.include_allowed ?? false,
    include_blocked: policy.audit?.include_blocked ?? true,
    include_approved: policy.audit?.include_approved ?? true,
    console_output: true,
  });

  const approval = createApprovalHandler(policy.approval);
  const guard = new ClawGuard(policy, logger, approval);

  return {
    guard,
    logger,

    /**
     * Wrap OpenClaw's bash skill
     */
    wrapBash: (originalBash: Function) => {
      return async (command: string, ...args: any[]) => {
        const result = await guard.checkShell(command);
        
        if (!result.allowed) {
          options.onBlock?.(result);
          if (options.strict) {
            throw new ClawGuardError('shell', command, result.reason);
          }
          return { 
            error: true, 
            message: `ClawGuard blocked: ${result.reason}`,
            clawguard: result 
          };
        }

        options.onApproval?.(result);
        return originalBash(command, ...args);
      };
    },

    /**
     * Wrap OpenClaw's file read operations
     */
    wrapFileRead: (originalRead: Function) => {
      return async (path: string, ...args: any[]) => {
        const result = await guard.checkFileRead(path);
        
        if (!result.allowed) {
          options.onBlock?.(result);
          if (options.strict) {
            throw new ClawGuardError('file_read', path, result.reason);
          }
          return { 
            error: true, 
            message: `ClawGuard blocked: ${result.reason}`,
            clawguard: result 
          };
        }

        return originalRead(path, ...args);
      };
    },

    /**
     * Wrap OpenClaw's file write operations
     */
    wrapFileWrite: (originalWrite: Function) => {
      return async (path: string, content: any, ...args: any[]) => {
        const result = await guard.checkFileWrite(path);
        
        if (!result.allowed) {
          options.onBlock?.(result);
          if (options.strict) {
            throw new ClawGuardError('file_write', path, result.reason);
          }
          return { 
            error: true, 
            message: `ClawGuard blocked: ${result.reason}`,
            clawguard: result 
          };
        }

        return originalWrite(path, content, ...args);
      };
    },

    /**
     * Wrap OpenClaw's fetch/HTTP operations
     */
    wrapFetch: (originalFetch: Function) => {
      return async (url: string, ...args: any[]) => {
        const result = await guard.checkNetwork(url);
        
        if (!result.allowed) {
          options.onBlock?.(result);
          if (options.strict) {
            throw new ClawGuardError('network', url, result.reason);
          }
          return { 
            error: true, 
            message: `ClawGuard blocked: ${result.reason}`,
            clawguard: result 
          };
        }

        return originalFetch(url, ...args);
      };
    },

    /**
     * Middleware for OpenClaw skill execution
     * Add this to OpenClaw's skill pipeline
     */
    skillMiddleware: async (skillName: string, action: string, params: any, next: Function) => {
      // Map skill names to check types
      const skillChecks: Record<string, () => Promise<CheckResult>> = {
        'bash': () => guard.checkShell(params.command || action),
        'shell': () => guard.checkShell(params.command || action),
        'read_file': () => guard.checkFileRead(params.path || action),
        'write_file': () => guard.checkFileWrite(params.path || action),
        'fetch': () => guard.checkNetwork(params.url || action),
        'http': () => guard.checkNetwork(params.url || action),
        'browser': () => guard.checkNetwork(params.url || action),
      };

      const checkFn = skillChecks[skillName.toLowerCase()];
      
      if (checkFn) {
        const result = await checkFn();
        if (!result.allowed) {
          options.onBlock?.(result);
          return { 
            blocked: true, 
            reason: result.reason,
            clawguard: result 
          };
        }
      }

      return next();
    },
  };
}

/**
 * Example OpenClaw skill with ClawGuard protection
 */
export const clawguardSkillExample = `
// Add to your OpenClaw skills directory
// skills/clawguard-bash.ts

import { createOpenClawGuard } from 'clawguard/integrations/openclaw';

let guard: Awaited<ReturnType<typeof createOpenClawGuard>>;

export const skill = {
  name: 'secure_bash',
  description: 'Execute bash commands with ClawGuard security',
  
  async initialize() {
    guard = await createOpenClawGuard({
      policyPath: './clawguard.yaml',
      onBlock: (result) => {
        console.log('🛡️ ClawGuard blocked:', result.action);
      },
      strict: false,
    });
  },

  async execute({ command }: { command: string }) {
    const result = await guard.guard.checkShell(command);
    
    if (!result.allowed) {
      return {
        success: false,
        error: \`Security policy blocked this command: \${result.reason}\`,
        suggestion: 'Try a different approach or request approval for this action.',
      };
    }

    // Execute the command using OpenClaw's built-in bash
    const { exec } = await import('child_process');
    const { promisify } = await import('util');
    const execAsync = promisify(exec);
    
    try {
      const { stdout, stderr } = await execAsync(command);
      return { success: true, stdout, stderr };
    } catch (error: any) {
      return { success: false, error: error.message };
    }
  }
};
`;

/**
 * OpenClaw configuration example
 */
export const openclawConfigExample = `
# Add to your OpenClaw config (claw.yaml or similar)

security:
  clawguard:
    enabled: true
    policy: ./clawguard.yaml
    strict: false
    notifications:
      on_block: true
      on_approval: true
`;