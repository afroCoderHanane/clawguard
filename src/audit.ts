/**
 * ClawGuard Audit Logger
 * Records all security decisions for compliance and debugging
 */

import { AuditConfig, AuditEntry, CheckResult, Decision } from './types';
import * as fs from 'fs';
import * as path from 'path';

export interface AuditLoggerOptions {
  enabled?: boolean;
  output?: string;
  include_allowed?: boolean;
  include_blocked?: boolean;
  include_approved?: boolean;
  console_output?: boolean;
}

export class AuditLogger {
  private options: Required<AuditLoggerOptions>;
  private stream: fs.WriteStream | null = null;

  constructor(options: AuditLoggerOptions = {}) {
    this.options = {
      enabled: options.enabled ?? true,
      output: options.output ?? './clawguard-audit.jsonl',
      include_allowed: options.include_allowed ?? false,
      include_blocked: options.include_blocked ?? true,
      include_approved: options.include_approved ?? true,
      console_output: options.console_output ?? false,
    };

    if (this.options.enabled && this.options.output) {
      this.initializeStream();
    }
  }

  private initializeStream(): void {
    const dir = path.dirname(this.options.output);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    this.stream = fs.createWriteStream(this.options.output, { flags: 'a' });
  }

  async log(result: CheckResult, context?: Record<string, any>): Promise<void> {
    if (!this.options.enabled) return;

    // Filter based on decision type
    if (result.decision === 'allow' && !this.options.include_allowed) return;
    if (result.decision === 'deny' && !this.options.include_blocked) return;
    if (result.decision === 'approve' && !this.options.include_approved) return;

    const entry: AuditEntry = {
      id: this.generateId(),
      timestamp: result.timestamp.toISOString(),
      action_type: result.action_type,
      action: result.action,
      decision: result.decision,
      reason: result.reason,
      policy_rule: result.policy_rule,
      approval_id: result.approval_id,
      context,
    };

    const line = JSON.stringify(entry) + '\n';

    if (this.stream) {
      this.stream.write(line);
    }

    if (this.options.console_output) {
      this.logToConsole(entry);
    }
  }

  private logToConsole(entry: AuditEntry): void {
    const icon = this.getDecisionIcon(entry.decision);
    const color = this.getDecisionColor(entry.decision);
    
    console.log(
      `${color}${icon} [${entry.timestamp}] ${entry.action_type.toUpperCase()}: ${entry.action}` +
      `\n   Decision: ${entry.decision} | Reason: ${entry.reason}\x1b[0m`
    );
  }

  private getDecisionIcon(decision: Decision): string {
    switch (decision) {
      case 'allow': return '✅';
      case 'deny': return '❌';
      case 'approve': return '👤';
      case 'timeout': return '⏰';
      default: return '❓';
    }
  }

  private getDecisionColor(decision: Decision): string {
    switch (decision) {
      case 'allow': return '\x1b[32m';   // Green
      case 'deny': return '\x1b[31m';    // Red
      case 'approve': return '\x1b[33m'; // Yellow
      case 'timeout': return '\x1b[35m'; // Magenta
      default: return '\x1b[0m';         // Reset
    }
  }

  private generateId(): string {
    return `audit_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
  }

  /**
   * Query the audit log (basic implementation)
   */
  async query(options: {
    since?: Date;
    until?: Date;
    action_type?: string;
    decision?: Decision;
    limit?: number;
  }): Promise<AuditEntry[]> {
    if (!this.options.output || !fs.existsSync(this.options.output)) {
      return [];
    }

    const content = fs.readFileSync(this.options.output, 'utf-8');
    const lines = content.trim().split('\n').filter(Boolean);
    
    let entries: AuditEntry[] = lines.map(line => JSON.parse(line));

    // Apply filters
    if (options.since) {
      entries = entries.filter(e => new Date(e.timestamp) >= options.since!);
    }
    if (options.until) {
      entries = entries.filter(e => new Date(e.timestamp) <= options.until!);
    }
    if (options.action_type) {
      entries = entries.filter(e => e.action_type === options.action_type);
    }
    if (options.decision) {
      entries = entries.filter(e => e.decision === options.decision);
    }

    // Apply limit (from end, most recent first)
    if (options.limit) {
      entries = entries.slice(-options.limit).reverse();
    }

    return entries;
  }

  /**
   * Generate a summary report
   */
  async generateReport(since?: Date): Promise<AuditReport> {
    const entries = await this.query({ since });

    const report: AuditReport = {
      period: {
        start: since?.toISOString() || 'all time',
        end: new Date().toISOString(),
      },
      total_actions: entries.length,
      by_decision: {
        allow: entries.filter(e => e.decision === 'allow').length,
        deny: entries.filter(e => e.decision === 'deny').length,
        approve: entries.filter(e => e.decision === 'approve').length,
        timeout: entries.filter(e => e.decision === 'timeout').length,
      },
      by_action_type: {
        shell: entries.filter(e => e.action_type === 'shell').length,
        file_read: entries.filter(e => e.action_type === 'file_read').length,
        file_write: entries.filter(e => e.action_type === 'file_write').length,
        network: entries.filter(e => e.action_type === 'network').length,
      },
      top_blocked: this.getTopBlocked(entries),
      recent_blocks: entries
        .filter(e => e.decision === 'deny')
        .slice(-10)
        .reverse(),
    };

    return report;
  }

  private getTopBlocked(entries: AuditEntry[]): Array<{ action: string; count: number }> {
    const blocked = entries.filter(e => e.decision === 'deny');
    const counts = new Map<string, number>();
    
    for (const entry of blocked) {
      const key = `${entry.action_type}:${entry.action}`;
      counts.set(key, (counts.get(key) || 0) + 1);
    }

    return Array.from(counts.entries())
      .map(([action, count]) => ({ action, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);
  }

  close(): void {
    if (this.stream) {
      this.stream.end();
      this.stream = null;
    }
  }
}

export interface AuditReport {
  period: {
    start: string;
    end: string;
  };
  total_actions: number;
  by_decision: Record<Decision, number>;
  by_action_type: Record<string, number>;
  top_blocked: Array<{ action: string; count: number }>;
  recent_blocks: AuditEntry[];
}