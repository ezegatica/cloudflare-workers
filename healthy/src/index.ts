import { ApiResponse, CheckResult, MAX_ATTEMPTS, NeonComputeInfo, Target, nowAR } from './types';

const RETRY_DELAY_MS = 10_000;

function getTargets(env: Env): Target[] {
	return [
		{
			environment: 'production',
			url: 'https://qmp.ezegatica.com/api/health/db',
			appUrl: 'https://qmp.ezegatica.com/app',
			neonBranchId: env.NEON_BRANCH_PROD,
			neonBranchName: 'main',
		},
		{
			environment: 'preview',
			url: 'https://qmp.preview.ezegatica.com/api/health/db',
			appUrl: 'https://qmp.preview.ezegatica.com',
			neonBranchId: env.NEON_BRANCH_PREVIEW,
			neonBranchName: 'dev',
		},
	];
}

const SECURITY_HEADERS: Record<string, string> = {
	'X-Content-Type-Options': 'nosniff',
	'X-Frame-Options': 'DENY',
	'Referrer-Policy': 'strict-origin-when-cross-origin',
};

export default {
	fetch(req, env, ctx) {
		return new Response('https://qmp.ezegatica.com', { status: 200, headers: SECURITY_HEADERS });
	},
	async scheduled(event, env, ctx): Promise<void> {
		// Se chequean ambos ambientes siempre, aunque el primero falle.
		const results = await Promise.all(getTargets(env).map((t) => checkTarget(t)));

		for (const r of results) {
			if (r.ok) {
				console.log(
					`${nowAR()} > [${r.target.environment}] > trigger fired at ${event.cron}: ${r.body?.message} (${r.fetchMs}ms, intentos: ${r.attempts})`,
				);
			}
		}

		const failed = results.filter((r) => !r.ok);
		if (failed.length > 0) {
			await handleError(env, event.cron, results, failed);
		}
	},
} satisfies ExportedHandler<Env>;

async function checkTarget(target: Target): Promise<CheckResult> {
	let last: CheckResult | undefined;
	for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
		last = await attemptOnce(target, attempt);
		if (last.ok) {
			last.recoveredOnRetry = attempt > 1;
			return last;
		}
		console.error(`${nowAR()} > [${target.environment}] intento ${attempt}/${MAX_ATTEMPTS} falló: ${last.detail}`);
		if (attempt < MAX_ATTEMPTS) await new Promise((r) => setTimeout(r, RETRY_DELAY_MS));
	}
	return last!;
}

async function attemptOnce(target: Target, attempt: number): Promise<CheckResult> {
	const start = Date.now();
	const base = { target, attempts: attempt, recoveredOnRetry: false };
	try {
		const response = await fetch(target.url, { cf: { cacheTtl: 0, cacheEverything: false } });
		const fetchMs = Date.now() - start;
		const common = {
			...base,
			httpStatus: response.status,
			fetchMs,
			vercelId: response.headers.get('x-vercel-id'),
			cfRay: response.headers.get('cf-ray'),
		};
		const text = await response.text();
		if (!response.ok) {
			return { ...common, ok: false, detail: `HTTP ${response.status} ${response.statusText} > ${text.slice(0, 1000)}` };
		}
		let body: ApiResponse;
		try {
			body = JSON.parse(text) as ApiResponse;
		} catch {
			return { ...common, ok: false, detail: `Respuesta no es JSON: ${text.slice(0, 1000)}` };
		}
		if (body.result == null) {
			return { ...common, ok: false, body, detail: JSON.stringify(body, null, 2) };
		}
		return { ...common, ok: true, body, detail: body.message };
	} catch (e) {
		return { ...base, ok: false, fetchMs: Date.now() - start, detail: `Fetch falló: ${(e as Error)?.message ?? e}` };
	}
}

interface NeonEndpoint {
	id: string;
	branch_id: string;
	current_state: string;
	last_active?: string;
}
interface NeonOperation {
	endpoint_id?: string;
	action: string;
	status: string;
	created_at: string;
	total_duration_ms?: number;
}

/** Estado de las computes de Neon por ambiente (vía API). Nunca lanza. */
async function getNeonInfo(env: Env, targets: Target[]): Promise<Record<string, NeonComputeInfo>> {
	const out: Record<string, NeonComputeInfo> = {};
	if (!env.NEON_API_KEY || !env.NEON_PROJECT_ID) {
		for (const t of targets) out[t.environment] = { error: 'NEON_API_KEY / NEON_PROJECT_ID no configurados' };
		return out;
	}
	try {
		const headers = { Authorization: `Bearer ${env.NEON_API_KEY}`, Accept: 'application/json' };
		const api = `https://console.neon.tech/api/v2/projects/${encodeURIComponent(env.NEON_PROJECT_ID)}`;
		const [epRes, opRes] = await Promise.all([
			fetch(`${api}/endpoints`, { headers }),
			fetch(`${api}/operations?limit=100`, { headers }),
		]);
		if (!epRes.ok || !opRes.ok) throw new Error(`Neon API HTTP ${epRes.status}/${opRes.status}`);
		const endpoints = ((await epRes.json()) as { endpoints: NeonEndpoint[] }).endpoints;
		const operations = ((await opRes.json()) as { operations: NeonOperation[] }).operations;

		for (const t of targets) {
			const ep = endpoints.find((e) => e.branch_id === t.neonBranchId);
			if (!ep) {
				out[t.environment] = { error: 'endpoint no encontrado para el branch' };
				continue;
			}
			const ops = operations
				.filter((o) => o.endpoint_id === ep.id)
				.sort((a, b) => b.created_at.localeCompare(a.created_at));
			const start = ops.find((o) => o.action === 'start_compute');
			const suspend = ops.find((o) => o.action === 'suspend_compute');
			out[t.environment] = {
				state: ep.current_state,
				lastActive: ep.last_active,
				lastStartAt: start?.created_at,
				lastStartMs: start?.total_duration_ms,
				lastSuspendAt: suspend?.created_at,
			};
		}
	} catch (e) {
		for (const t of targets) out[t.environment] = { error: (e as Error)?.message ?? String(e) };
	}
	return out;
}

async function handleError(env: Env, cron: string, all: CheckResult[], failed: CheckResult[]): Promise<void> {
	console.error(`${nowAR()} > cron failed (${failed.map((f) => f.target.environment).join(' + ')})`);
	const neon = await getNeonInfo(env, all.map((r) => r.target));

	const mailRes = await env.MAILER.send({
		template: 'healthy-qmp-alert',
		templateVersion: 1,
		sender: 'alerts-qmp',
		sourceApp: 'healthy',
		environment: env.APP_ENV === 'preview' ? 'preview' : 'production',
		to: 'Eze <qmp@ezegatica.com>',
		idempotencyKey: `healthy-qmp-${new Date().toISOString().slice(0, 13)}`,
		params: {
			cron,
			neonProjectId: env.NEON_PROJECT_ID,
			maxAttempts: MAX_ATTEMPTS,
			all,
			failed,
			neon,
			checkedAtIso: new Date().toISOString(),
		},
	});

	if (!mailRes.ok) {
		console.error(`${nowAR()} > Error al enviar el mail vía mailer: ${mailRes.error}`);
	}
}
