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

function toAR(iso?: string): string {
	return iso ? new Date(iso).toLocaleString('es-AR', { timeZone: 'America/Argentina/Buenos_Aires' }) : 'n/a';
}

function escapeHtml(s: string): string {
	return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function section(r: CheckResult, neon?: NeonComputeInfo): string {
	const status = r.ok
		? `✅ OK${r.recoveredOnRetry ? ' (se recuperó en el reintento)' : ''}`
		: `❌ FALLÓ (${r.attempts}/${MAX_ATTEMPTS} intentos)`;
	const err = r.body?.error;
	const lines = [
		`Estado: ${status}`,
		`HTTP: ${r.httpStatus ?? 'n/a'} | Tiempo de respuesta: ${r.fetchMs ?? '?'}ms`,
		`x-vercel-id: ${r.vercelId ?? 'n/a'} | cf-ray: ${r.cfRay ?? 'n/a'}`,
	];
	if (r.body?.durationMs != null) lines.push(`Duración en el endpoint: ${r.body.durationMs}ms`);
	if (r.body?.region) lines.push(`Región de la función: ${r.body.region}`);
	if (err) {
		lines.push(`Error: ${err.name ?? ''} ${err.prismaCode ? `[${err.prismaCode}]` : ''} (paso: ${err.failedStep ?? '?'})`);
		if (err.message) lines.push(`Mensaje:\n${err.message}`);
	}
	if (!r.ok) lines.push(`Detalle:\n${r.detail}`);

	lines.push('', `Neon compute (${r.target.neonBranchName}):`);
	if (!neon) {
		lines.push('  sin datos (Neon no configurado)');
	} else if (neon.error) {
		lines.push(`  no se pudo consultar: ${neon.error}`);
	} else {
		lines.push(
			`  Estado: ${neon.state ?? 'n/a'} | Última actividad: ${toAR(neon.lastActive)}`,
			`  Último start_compute: ${toAR(neon.lastStartAt)} (${neon.lastStartMs ?? '?'}ms)`,
			`  Última suspensión: ${toAR(neon.lastSuspendAt)}`,
		);
	}
	return `<h3>${r.target.environment}</h3><pre>${escapeHtml(lines.join('\n'))}</pre>`;
}

export function buildEmail(opts: {
	cron: string;
	neonProjectId: string;
	all: CheckResult[];
	failed: CheckResult[];
	neon: Record<string, NeonComputeInfo | undefined>;
}): { subject: string; html: string } {
	const { cron, neonProjectId, all, failed, neon } = opts;
	const envNames = failed.map((f) => f.target.environment).join(' + ');
	const links = failed
		.flatMap((f) => [
			`<a href="https://console.neon.tech/app/projects/${neonProjectId}/branches/${f.target.neonBranchId}">Neon (${f.target.neonBranchName})</a>`,
			`<a href="${f.target.appUrl}">QMP ${f.target.environment}</a>`,
		])
		.join(' | ');

	return {
		subject: `Base de datos de QMP caída (${envNames})`,
		html: `
		<p>La pegada de hank (healthy) tiró error para: <b>${envNames}</b></p>
		<p>Hora (AR): ${nowAR()} | Cron: ${cron}</p>
		<p>Posible causa si el error es de inicialización/timeout: cold start de Neon (la compute escala a cero tras 5 min sin uso).
		Mirá abajo la duración del último <code>start_compute</code>.</p>
		${all.map((r) => section(r, neon[r.target.environment])).join('<hr>')}
		<hr>
		<a href="https://dash.cloudflare.com/c0d489e9d849b2347d806c2556279c9c/ezegatica.com">Link a Cloudflare</a> |
		${links} |
		<a href="https://vercel.com/gati/qmp/logs">Logs de Vercel</a> |
		<a href="https://console.neon.tech/app/projects/${neonProjectId}/monitoring">Monitoreo Neon</a> |
		<a href="https://neonstatus.com">Status de Neon</a>
		`,
	};
}
