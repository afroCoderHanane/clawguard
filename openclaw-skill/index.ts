/**
 * ClawGuard OpenClaw Skill
 * Security layer that intercepts and validates OpenClaw actions
 */

// Note: When installed via npm, change these to: import { ... } from 'clawguard';
import { ClawGuard } from '../src/guard';
import { loadPolicy } from '../src/policy';
import { AuditLogger } from '../src/audit';
import { TerminalApprovalHandler } from '../src/approval';
import * as fs from 'fs';
import * as path from 'path';

let guard: ClawGuard | null = null;

/**
 * Initialize ClawGuard with policy
 */
async function initialize() {
    if (guard) return guard;

    // Look for policy in common locations
    const policyPaths = [
        './clawguard.yaml',
        './clawguard.yml',
        '~/.config/clawguard/policy.yaml',
    ];

    let policyPath = policyPaths.find(p => {
        const resolved = p.replace('~', process.env.HOME || '');
        return fs.existsSync(resolved);
    });

    if (!policyPath) {
        console.warn('⚠️ ClawGuard: No policy file found. Using permissive defaults.');
        policyPath = './clawguard.yaml';
    }

    try {
        const policy = await loadPolicy(policyPath);
        const logger = new AuditLogger({
            enabled: policy.audit?.enabled ?? true,
            output: policy.audit?.output ?? './clawguard-audit.jsonl',
            include_blocked: true,
            include_approved: true,
        });
        const approval = new TerminalApprovalHandler({ timeout: 60 });

        guard = new ClawGuard(policy, logger, approval);
        console.log('🛡️ ClawGuard initialized');
        return guard;
    } catch (error) {
        console.error('❌ ClawGuard initialization failed:', error);
        throw error;
    }
}

/**
 * Check if a shell command is allowed
 */
export async function clawguard_check_shell(command: string): Promise<{
    allowed: boolean;
    reason: string;
    requiresApproval?: boolean;
}> {
    const g = await initialize();
    const result = await g.checkShell(command);

    if (!result.allowed) {
        console.log(`🛡️ ClawGuard blocked shell: ${command}`);
        console.log(`   Reason: ${result.reason}`);
    }

    return {
        allowed: result.allowed,
        reason: result.reason,
        requiresApproval: result.decision === 'approve',
    };
}

/**
 * Check if a file operation is allowed
 */
export async function clawguard_check_file(
    filePath: string,
    operation: 'read' | 'write'
): Promise<{
    allowed: boolean;
    reason: string;
}> {
    const g = await initialize();
    const result = operation === 'read'
        ? await g.checkFileRead(filePath)
        : await g.checkFileWrite(filePath);

    if (!result.allowed) {
        console.log(`🛡️ ClawGuard blocked file ${operation}: ${filePath}`);
        console.log(`   Reason: ${result.reason}`);
    }

    return {
        allowed: result.allowed,
        reason: result.reason,
    };
}

/**
 * Check if a network request is allowed
 */
export async function clawguard_check_network(url: string): Promise<{
    allowed: boolean;
    reason: string;
}> {
    const g = await initialize();
    const result = await g.checkNetwork(url);

    if (!result.allowed) {
        console.log(`🛡️ ClawGuard blocked network: ${url}`);
        console.log(`   Reason: ${result.reason}`);
    }

    return {
        allowed: result.allowed,
        reason: result.reason,
    };
}

/**
 * Get audit log summary
 */
export async function clawguard_audit_summary(): Promise<{
    total: number;
    blocked: number;
    allowed: number;
    approved: number;
}> {
    // This would read from the audit log file
    // For now, return placeholder
    return {
        total: 0,
        blocked: 0,
        allowed: 0,
        approved: 0,
    };
}

// Export skill metadata
export const skill = {
    name: 'clawguard',
    description: 'Security layer that monitors and controls OpenClaw actions',
    version: '0.1.0',
    tools: [
        {
            name: 'clawguard_check_shell',
            description: 'Check if a shell command is allowed by security policy',
            parameters: {
                command: { type: 'string', description: 'The shell command to check' },
            },
        },
        {
            name: 'clawguard_check_file',
            description: 'Check if a file operation is allowed by security policy',
            parameters: {
                filePath: { type: 'string', description: 'Path to the file' },
                operation: { type: 'string', enum: ['read', 'write'], description: 'Type of operation' },
            },
        },
        {
            name: 'clawguard_check_network',
            description: 'Check if a network request is allowed by security policy',
            parameters: {
                url: { type: 'string', description: 'URL to check' },
            },
        },
    ],
};
