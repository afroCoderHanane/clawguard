/**
 * ClawGuard Approval Handlers
 * Human-in-the-loop approval for sensitive actions
 */

import { ApprovalRequest, ApprovalResponse, ApprovalConfig } from './types';
import * as readline from 'readline';

export interface ApprovalHandler {
    requestApproval(request: ApprovalRequest): Promise<ApprovalResponse>;
}

/**
 * Terminal-based approval - prompts user in CLI
 */
export class TerminalApprovalHandler implements ApprovalHandler {
    private timeout: number;

    constructor(config: { timeout?: number } = {}) {
        this.timeout = config.timeout ?? 60;
    }

    async requestApproval(request: ApprovalRequest): Promise<ApprovalResponse> {
        return new Promise((resolve) => {
            const rl = readline.createInterface({
                input: process.stdin,
                output: process.stdout,
            });

            console.log('\n' + '='.repeat(60));
            console.log('🛡️  CLAWGUARD APPROVAL REQUIRED');
            console.log('='.repeat(60));
            console.log(`Action Type: ${request.action_type.toUpperCase()}`);
            console.log(`Action:      ${request.action}`);
            console.log(`Reason:      ${request.reason}`);
            console.log(`Policy Rule: ${request.policy_rule}`);
            console.log(`Timeout:     ${this.timeout}s`);
            console.log('='.repeat(60));

            const timer = setTimeout(() => {
                console.log('\n⏰ Approval timed out - DENIED');
                rl.close();
                resolve({
                    id: request.id,
                    approved: false,
                    reason: 'Timeout',
                    timestamp: new Date(),
                });
            }, this.timeout * 1000);

            rl.question('\nApprove this action? [y/N]: ', (answer) => {
                clearTimeout(timer);
                rl.close();

                const approved = answer.toLowerCase() === 'y' || answer.toLowerCase() === 'yes';

                console.log(approved ? '✅ APPROVED' : '❌ DENIED');

                resolve({
                    id: request.id,
                    approved,
                    approver: 'terminal_user',
                    reason: approved ? 'User approved' : 'User denied',
                    timestamp: new Date(),
                });
            });
        });
    }
}

/**
 * Webhook-based approval - sends request to external service
 */
export class WebhookApprovalHandler implements ApprovalHandler {
    private webhookUrl: string;
    private timeout: number;

    constructor(config: { webhook_url: string; timeout?: number }) {
        this.webhookUrl = config.webhook_url;
        this.timeout = config.timeout ?? 60;
    }

    async requestApproval(request: ApprovalRequest): Promise<ApprovalResponse> {
        try {
            // Send approval request to webhook
            const response = await fetch(this.webhookUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    type: 'approval_request',
                    ...request,
                }),
                signal: AbortSignal.timeout(this.timeout * 1000),
            });

            if (!response.ok) {
                throw new Error(`Webhook returned ${response.status}`);
            }

            const result = await response.json() as { approved?: boolean; approver?: string; reason?: string };

            return {
                id: request.id,
                approved: result.approved === true,
                approver: result.approver,
                reason: result.reason,
                timestamp: new Date(),
            };
        } catch (error: any) {
            return {
                id: request.id,
                approved: false,
                reason: `Webhook error: ${error.message}`,
                timestamp: new Date(),
            };
        }
    }
}

/**
 * Slack-based approval - sends interactive message to Slack
 */
export class SlackApprovalHandler implements ApprovalHandler {
    private webhookUrl: string;
    private channel: string;
    private timeout: number;
    private callbackUrl?: string;

    constructor(config: {
        webhook_url: string;
        channel: string;
        timeout?: number;
        callback_url?: string;
    }) {
        this.webhookUrl = config.webhook_url;
        this.channel = config.channel;
        this.timeout = config.timeout ?? 60;
        this.callbackUrl = config.callback_url;
    }

    async requestApproval(request: ApprovalRequest): Promise<ApprovalResponse> {
        // Send Slack message with approval buttons
        const message = {
            channel: this.channel,
            text: `🛡️ ClawGuard Approval Required`,
            blocks: [
                {
                    type: 'header',
                    text: { type: 'plain_text', text: '🛡️ ClawGuard Approval Required' }
                },
                {
                    type: 'section',
                    fields: [
                        { type: 'mrkdwn', text: `*Action Type:*\n${request.action_type}` },
                        { type: 'mrkdwn', text: `*Policy Rule:*\n${request.policy_rule}` },
                    ]
                },
                {
                    type: 'section',
                    text: { type: 'mrkdwn', text: `*Action:*\n\`\`\`${request.action}\`\`\`` }
                },
                {
                    type: 'section',
                    text: { type: 'mrkdwn', text: `*Reason:*\n${request.reason}` }
                },
                {
                    type: 'actions',
                    elements: [
                        {
                            type: 'button',
                            text: { type: 'plain_text', text: '✅ Approve' },
                            style: 'primary',
                            action_id: `approve_${request.id}`,
                            value: request.id,
                        },
                        {
                            type: 'button',
                            text: { type: 'plain_text', text: '❌ Deny' },
                            style: 'danger',
                            action_id: `deny_${request.id}`,
                            value: request.id,
                        },
                    ]
                },
                {
                    type: 'context',
                    elements: [
                        { type: 'mrkdwn', text: `⏰ Timeout: ${this.timeout}s | Request ID: ${request.id}` }
                    ]
                }
            ]
        };

        try {
            await fetch(this.webhookUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(message),
            });

            // If no callback URL, we can't wait for response - deny by default
            if (!this.callbackUrl) {
                console.log('⚠️  Slack approval sent but no callback configured - denying by default');
                return {
                    id: request.id,
                    approved: false,
                    reason: 'No callback configured for Slack approval',
                    timestamp: new Date(),
                };
            }

            // Poll callback URL for response (simplified implementation)
            // In production, you'd use Slack's interactive components properly
            return this.pollForResponse(request.id);

        } catch (error: any) {
            return {
                id: request.id,
                approved: false,
                reason: `Slack error: ${error.message}`,
                timestamp: new Date(),
            };
        }
    }

    private async pollForResponse(requestId: string): Promise<ApprovalResponse> {
        const startTime = Date.now();
        const pollInterval = 2000; // 2 seconds

        while (Date.now() - startTime < this.timeout * 1000) {
            try {
                const response = await fetch(`${this.callbackUrl}?request_id=${requestId}`);
                const result = await response.json() as { status?: string; approved?: boolean; approver?: string; reason?: string };

                if (result.status === 'pending') {
                    await new Promise(r => setTimeout(r, pollInterval));
                    continue;
                }

                return {
                    id: requestId,
                    approved: result.approved === true,
                    approver: result.approver,
                    reason: result.reason,
                    timestamp: new Date(),
                };
            } catch {
                await new Promise(r => setTimeout(r, pollInterval));
            }
        }

        return {
            id: requestId,
            approved: false,
            reason: 'Timeout waiting for Slack approval',
            timestamp: new Date(),
        };
    }
}

/**
 * Auto-deny handler - for testing or strict mode
 */
export class AutoDenyHandler implements ApprovalHandler {
    async requestApproval(request: ApprovalRequest): Promise<ApprovalResponse> {
        return {
            id: request.id,
            approved: false,
            reason: 'Auto-deny policy in effect',
            timestamp: new Date(),
        };
    }
}

/**
 * Auto-approve handler - USE WITH CAUTION, for testing only
 */
export class AutoApproveHandler implements ApprovalHandler {
    async requestApproval(request: ApprovalRequest): Promise<ApprovalResponse> {
        console.warn('⚠️  Auto-approve is enabled - this should only be used for testing!');
        return {
            id: request.id,
            approved: true,
            approver: 'auto_approve',
            reason: 'Auto-approved (testing mode)',
            timestamp: new Date(),
        };
    }
}

/**
 * Factory function to create approval handler from config
 */
export function createApprovalHandler(config: ApprovalConfig): ApprovalHandler {
    switch (config.method) {
        case 'terminal':
            return new TerminalApprovalHandler({ timeout: config.timeout });
        case 'webhook':
            if (!config.webhook_url) throw new Error('webhook_url required for webhook approval');
            return new WebhookApprovalHandler({
                webhook_url: config.webhook_url,
                timeout: config.timeout
            });
        case 'slack':
            if (!config.webhook_url) throw new Error('webhook_url required for Slack approval');
            if (!config.slack_channel) throw new Error('slack_channel required for Slack approval');
            return new SlackApprovalHandler({
                webhook_url: config.webhook_url,
                channel: config.slack_channel,
                timeout: config.timeout,
            });
        default:
            return new TerminalApprovalHandler({ timeout: config.timeout });
    }
}