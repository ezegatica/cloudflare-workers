export interface ApiResponse {
	message: string;
	result: Array<{ '?column?': number }> | null;
	error?: { name?: string; message?: string; prismaCode?: string; clientVersion?: string; failedStep?: string };
	durationMs?: number;
	region?: string;
	vercelEnv?: string;
}

export interface Target {
	environment: 'production' | 'preview';
	url: string;
	appUrl: string;
	neonBranchId: string;
	neonBranchName: string;
}

export interface CheckResult {
	target: Target;
	ok: boolean;
	attempts: number;
	recoveredOnRetry: boolean;
	httpStatus?: number;
	fetchMs?: number;
	vercelId?: string | null;
	cfRay?: string | null;
	detail: string;
	body?: ApiResponse;
}

export interface NeonComputeInfo {
	state?: string;
	lastActive?: string;
	lastStartAt?: string;
	lastStartMs?: number;
	lastSuspendAt?: string;
	error?: string;
}

export const MAX_ATTEMPTS = 2;

export function nowAR(): string {
	return new Date().toLocaleString('es-AR', { timeZone: 'America/Argentina/Buenos_Aires' });
}
