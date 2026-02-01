/**
 * ClawGuard Type Definitions
 */

export type Decision = 'allow' | 'deny' | 'approve' | 'timeout';
export type ActionType = 'shell' | 'file_read' | 'file_write' | 'network' | 'browser';
export type PolicyMode = 'allowlist' | 'blocklist';
export type ApprovalMethod = 'terminal' | 'slack' | 'telegram' | 'webhook';

export interface Policy {
  version: number;
  name: string;
  shell: ShellPolicy;
  filesystem: FilesystemPolicy;
  network: NetworkPolicy;
  approval: ApprovalConfig;
  audit: AuditConfig;
}

export interface ShellPolicy {
  mode: PolicyMode;
  allowed: string[];
  blocked: string[];
  require_approval: string[];
}

export interface FilesystemPolicy {
  read: string[];
  write: string[];
  blocked: string[];
}

export interface NetworkPolicy {
  mode: PolicyMode;
  allowed_domains: string[];
  blocked_domains: string[];
  blocked_patterns: string[];
}

export interface ApprovalConfig {
  method: ApprovalMethod;
  timeout: number;
  default_on_timeout: 'allow' | 'deny';
  webhook_url?: string;
  slack_channel?: string;
  telegram_chat_id?: string;
}

export interface AuditConfig {
  enabled: boolean;
  output: string;
  include_allowed: boolean;
  include_blocked: boolean;
  include_approved: boolean;
}

export interface CheckResult {
  allowed: boolean;
  decision: Decision;
  reason: string;
  action_type: ActionType;
  action: string;
  timestamp: Date;
  policy_rule?: string;
  approval_id?: string;
}

export interface AuditEntry {
  id: string;
  timestamp: string;
  action_type: ActionType;
  action: string;
  decision: Decision;
  reason: string;
  policy_rule?: string;
  approval_id?: string;
  context?: Record<string, any>;
}

export interface ApprovalRequest {
  id: string;
  action_type: ActionType;
  action: string;
  reason: string;
  policy_rule: string;
  timestamp: Date;
  timeout: number;
}

export interface ApprovalResponse {
  id: string;
  approved: boolean;
  approver?: string;
  reason?: string;
  timestamp: Date;
}

// Wrapper types for agent integration
export interface ShellExecutor {
  (command: string): Promise<{ stdout: string; stderr: string; code: number }>;
}

export interface FileReader {
  (path: string): Promise<string | Buffer>;
}

export interface FileWriter {
  (path: string, content: string | Buffer): Promise<void>;
}

export interface HttpClient {
  (url: string, options?: RequestInit): Promise<Response>;
}

export interface GuardedExecutors {
  shell: ShellExecutor;
  readFile: FileReader;
  writeFile: FileWriter;
  fetch: HttpClient;
}