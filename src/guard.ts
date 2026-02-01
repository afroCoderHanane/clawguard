/**
 * ClawGuard - Main Guard Class
 * Coordinates policy checks, approvals, and audit logging
 */

import { Policy, CheckResult, ActionType, Decision, GuardedExecutors } from './types';
import { PolicyEngine } from './policy';
import { AuditLogger } from './audit';
import { ApprovalHandler } from './approval';
import { exec } from 'child_process';
import { promisify } from 'util';
import * as fs from 'fs/promises';

const execAsync = promisify(exec);

export class ClawGuard {
  private engine: PolicyEngine;
  private logger: AuditLogger;
  private approval: ApprovalHandler;
  private policy: Policy;

  constructor(policy: Policy, logger: AuditLogger, approval: ApprovalHandler) {
    this.policy = policy;
    this.engine = new PolicyEngine(policy);
    this.logger = logger;
    this.approval = approval;
  }

  /**
   * Check if a shell command is allowed
   */
  async checkShell(command: string): Promise<CheckResult> {
    const check = this.engine.checkShellCommand(command);
    
    let decision: Decision;
    let reason: string;

    if (check.allowed) {
      decision = 'allow';
      reason = `Matched rule: ${check.rule}`;
    } else if (check.requiresApproval) {
      // Request human approval
      const approved = await this.approval.requestApproval({
        id: this.generateId(),
        action_type: 'shell',
        action: command,
        reason: `Command requires approval: ${check.rule}`,
        policy_rule: check.rule || '',
        timestamp: new Date(),
        timeout: this.policy.approval.timeout,
      });

      decision = approved.approved ? 'approve' : 'deny';
      reason = approved.approved 
        ? `Approved by ${approved.approver || 'user'}` 
        : `Denied: ${approved.reason || 'Not approved'}`;
    } else {
      decision = 'deny';
      reason = `Blocked by rule: ${check.rule}`;
    }

    const result: CheckResult = {
      allowed: decision === 'allow' || decision === 'approve',
      decision,
      reason,
      action_type: 'shell',
      action: command,
      timestamp: new Date(),
      policy_rule: check.rule,
    };

    await this.logger.log(result);
    return result;
  }

  /**
   * Check if file read is allowed
   */
  async checkFileRead(filePath: string): Promise<CheckResult> {
    const check = this.engine.checkFileRead(filePath);

    const result: CheckResult = {
      allowed: check.allowed,
      decision: check.allowed ? 'allow' : 'deny',
      reason: check.allowed 
        ? `Matched rule: ${check.rule}` 
        : `Blocked by rule: ${check.rule}`,
      action_type: 'file_read',
      action: filePath,
      timestamp: new Date(),
      policy_rule: check.rule,
    };

    await this.logger.log(result);
    return result;
  }

  /**
   * Check if file write is allowed
   */
  async checkFileWrite(filePath: string): Promise<CheckResult> {
    const check = this.engine.checkFileWrite(filePath);

    const result: CheckResult = {
      allowed: check.allowed,
      decision: check.allowed ? 'allow' : 'deny',
      reason: check.allowed 
        ? `Matched rule: ${check.rule}` 
        : `Blocked by rule: ${check.rule}`,
      action_type: 'file_write',
      action: filePath,
      timestamp: new Date(),
      policy_rule: check.rule,
    };

    await this.logger.log(result);
    return result;
  }

  /**
   * Check if network request is allowed
   */
  async checkNetwork(url: string): Promise<CheckResult> {
    const check = this.engine.checkNetwork(url);

    const result: CheckResult = {
      allowed: check.allowed,
      decision: check.allowed ? 'allow' : 'deny',
      reason: check.allowed 
        ? `Matched rule: ${check.rule}` 
        : `Blocked by rule: ${check.rule}`,
      action_type: 'network',
      action: url,
      timestamp: new Date(),
      policy_rule: check.rule,
    };

    await this.logger.log(result);
    return result;
  }

  /**
   * Create guarded wrappers for common operations
   * Use these to wrap the agent's executors
   */
  createGuardedExecutors(originalExecutors: {
    shell?: (cmd: string) => Promise<any>;
    readFile?: (path: string) => Promise<any>;
    writeFile?: (path: string, content: any) => Promise<void>;
    fetch?: (url: string, opts?: any) => Promise<any>;
  }): GuardedExecutors {
    return {
      shell: async (command: string) => {
        const check = await this.checkShell(command);
        if (!check.allowed) {
          throw new ClawGuardError('shell', command, check.reason);
        }
        if (originalExecutors.shell) {
          return originalExecutors.shell(command);
        }
        return execAsync(command);
      },

      readFile: async (path: string) => {
        const check = await this.checkFileRead(path);
        if (!check.allowed) {
          throw new ClawGuardError('file_read', path, check.reason);
        }
        if (originalExecutors.readFile) {
          return originalExecutors.readFile(path);
        }
        return fs.readFile(path);
      },

      writeFile: async (path: string, content: string | Buffer) => {
        const check = await this.checkFileWrite(path);
        if (!check.allowed) {
          throw new ClawGuardError('file_write', path, check.reason);
        }
        if (originalExecutors.writeFile) {
          return originalExecutors.writeFile(path, content);
        }
        return fs.writeFile(path, content);
      },

      fetch: async (url: string, options?: RequestInit) => {
        const check = await this.checkNetwork(url);
        if (!check.allowed) {
          throw new ClawGuardError('network', url, check.reason);
        }
        if (originalExecutors.fetch) {
          return originalExecutors.fetch(url, options);
        }
        return fetch(url, options);
      },
    };
  }

  private generateId(): string {
    return `cg_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
  }
}

/**
 * Custom error for blocked actions
 */
export class ClawGuardError extends Error {
  constructor(
    public actionType: ActionType,
    public action: string,
    public reason: string
  ) {
    super(`ClawGuard blocked ${actionType}: ${action} - ${reason}`);
    this.name = 'ClawGuardError';
  }
}