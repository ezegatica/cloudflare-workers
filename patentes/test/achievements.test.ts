import { describe, expect, it } from 'vitest';
import {
	computeBacktrackedAchievements,
	computeLeaderboardMetrics,
	generateInviteCode,
} from '../src/achievements';

describe('server achievements & invite codes', () => {
	it('generateInviteCode builds slug + 6 random alphanumeric suffix', () => {
		const code = generateInviteCode('Cazadores de Recoleta!!');
		expect(code).toMatch(/^cazadores-de-recolet-[a-z0-9]{6}$/);

		const fallback = generateInviteCode('!!!');
		expect(fallback).toMatch(/^grupo-[a-z0-9]{6}$/);

		const a = generateInviteCode('Amigos');
		const b = generateInviteCode('Amigos');
		expect(a).not.toBe(b);
	});

	it('computeBacktrackedAchievements records exact earliest capture timestamp for each badge', () => {
		const items = [
			// Out-of-order deliberately to ensure chronological replay
			{ patente: 'D005AHX', date: '2026-06-06T12:00:00.000Z' }, // Oceanía -> completes 5th continent!
			{ patente: 'D001ACA', carMake: 'Mercedes-Benz', date: '2026-06-01T10:00:00.000Z' }, // embajador + patriota + Europa
			{ patente: 'D001ACA', carMake: 'Mercedes-Benz', date: '2026-06-02T10:00:00.000Z' }, // dejavu
			{ patente: 'D002AAX', date: '2026-06-03T10:00:00.000Z' }, // reliquia
			{ patente: 'D003BHX', date: '2026-06-04T10:00:00.000Z' }, // América
			{ patente: 'C010BWX', date: '2026-06-05T10:00:00.000Z' }, // Asia
			{ patente: 'D004BBX', date: '2026-06-05T15:00:00.000Z' }, // África
			{ patente: 'I001RWX', date: '2026-06-07T09:00:00.000Z' }, // multilateral
		];

		const result = computeBacktrackedAchievements(items);
		const map = new Map(result.map((r) => [r.achievementId, r.unlockedAt]));

		expect(map.get('embajador')).toBe('2026-06-01T10:00:00.000Z');
		expect(map.get('patriota')).toBe('2026-06-01T10:00:00.000Z');
		expect(map.get('dejavu')).toBe('2026-06-02T10:00:00.000Z');
		expect(map.get('reliquia')).toBe('2026-06-03T10:00:00.000Z');
		expect(map.get('vuelta')).toBe('2026-06-06T12:00:00.000Z');
		expect(map.get('multilateral')).toBe('2026-06-07T09:00:00.000Z');
	});

	it('computeLeaderboardMetrics calculates score accurately without GPS', () => {
		const items = [
			{ patente: 'D001ACA', carMake: 'Mercedes-Benz', date: '2026-06-01T10:00:00.000Z' }, // DE chief + patriot
			{ patente: 'D002AAX', date: '2026-06-02T10:00:00.000Z' }, // VA reliquia
			{ patente: 'I001RWX', date: '2026-06-03T10:00:00.000Z' }, // UN org
		];
		const metrics = computeLeaderboardMetrics(items, 4);
		expect(metrics).toEqual({
			totalCaptures: 3,
			uniquePlates: 3,
			uniqueCountries: 2,
			uniqueOrgs: 1,
			chiefCount: 1,
			achievementCount: 4,
			// 2*10 + 1*10 + 3 + 1*5 + 1*15 + 1*5 = 58
			points: 58,
		});
	});
});
