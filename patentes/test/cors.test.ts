import { describe, expect, it } from 'vitest';
import { buildCorsHeaders, isAllowedOrigin } from '../src/cors';

describe('patentes CORS & security headers', () => {
	it('allows legitimate ecosystem origins and blocks bypass attempts', () => {
		expect(isAllowedOrigin('https://saul.eze.net.ar')).toBe(true);
		expect(isAllowedOrigin('https://app.ezegatica.com')).toBe(true);
		expect(isAllowedOrigin('https://saul-preview-gati.vercel.app')).toBe(true);
		expect(isAllowedOrigin('http://localhost:5173')).toBe(true);

		expect(isAllowedOrigin('https://evilezegatica.com')).toBe(false);
		expect(isAllowedOrigin('https://evil.eze.net.ar.attacker.com')).toBe(false);
		expect(isAllowedOrigin('https://foo.bar-gati.vercel.app')).toBe(false);
		expect(isAllowedOrigin('https://user:pass@saul.eze.net.ar')).toBe(false);
		expect(isAllowedOrigin('http://saul.eze.net.ar')).toBe(false);
	});

	it('never combines wildcard ACAO with credentials', () => {
		const noOrigin = buildCorsHeaders(new Request('https://saul.eze.net.ar/health'));
		expect(noOrigin['Access-Control-Allow-Origin']).toBe('*');
		expect(noOrigin['Access-Control-Allow-Credentials']).toBeUndefined();

		const badOrigin = buildCorsHeaders(
			new Request('https://saul.eze.net.ar/health', {
				headers: { Origin: 'https://evil.example' },
			})
		);
		expect(badOrigin['Access-Control-Allow-Origin']).toBeUndefined();
	});
});
