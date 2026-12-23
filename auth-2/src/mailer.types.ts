export interface MailerSendInput {
	template: string;
	templateVersion: number;
	params: Record<string, unknown>;
	to: string | string[];
	sender?: string;
	sourceApp: string;
	environment?: 'production' | 'preview' | 'development';
	idempotencyKey?: string;
	replyTo?: string;
}

export interface MailerSendResult {
	ok: boolean;
	logId: string;
	status: 'sent' | 'failed' | 'intercepted' | 'redirected';
	resendId?: string;
	error?: string;
}

export interface MailerService {
	send(input: MailerSendInput): Promise<MailerSendResult>;
	listLogs(filters?: Record<string, unknown>): Promise<unknown>;
	getLog(id: string, options?: { includeResendStatus?: boolean }): Promise<unknown>;
	retryLog(id: string, options?: { forceSend?: boolean }): Promise<MailerSendResult>;
	sendTestEmail(input: {
		templateId: string;
		variant?: string;
		to: string;
		mode?: 'send' | 'sink';
		triggeredBy: string;
	}): Promise<MailerSendResult>;
	listTemplates(): Promise<unknown>;
	setTemplateOverride(
		templateId: string,
		modeOverride: 'default' | 'sink' | 'redirect' | 'disabled',
		updatedBy: string
	): Promise<{ ok: boolean; error?: string }>;
	recordWebhookEvent(input: {
		resendId: string;
		eventType: string;
		timestampMs: number;
	}): Promise<{ ok: boolean; updated: number }>;
}
