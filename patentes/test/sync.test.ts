import { describe, expect, it } from 'vitest';
import {
	mergeSyncState,
	sanitizeIncomingItems,
	sanitizeIncomingTombstones,
	type PatenteRow,
} from '../src/sync';

const NOW = '2026-12-13T19:00:00.000Z';

describe('saul sync engine', () => {
	it('imports initial local items cleanly on first sync', () => {
		const incoming = sanitizeIncomingItems(
			[
				{
					id: 'legacy:D001BGA|2026-01-01T10:00:00.000Z|-34.603722|-58.381592',
					patente: 'd001bga',
					country: 'REINO DE ESPAÑA',
					lat: -34.603722,
					lon: -58.381592,
					date: '2026-01-01T10:00:00.000Z',
				},
			],
			NOW
		);

		const result = mergeSyncState([], incoming, [], NOW);
		expect(result.changed).toBe(true);
		expect(result.stats).toEqual({ added: 1, updated: 0, deleted: 0, total: 1 });
		expect(result.activeItems[0].patente).toBe('D001BGA');
		expect(result.activeItems[0].country).toBe('REINO DE ESPAÑA');
	});

	it('deduplicates identical legacy items synced from two devices', () => {
		const id = 'legacy:D001BGA|2026-01-01T10:00:00.000Z|-34.603722|-58.381592';
		const existing: PatenteRow[] = [
			{
				user_id: 'u1',
				item_id: id,
				patente: 'D001BGA',
				country: 'REINO DE ESPAÑA',
				lat: -34.603722,
				lon: -58.381592,
				date: '2026-01-01T10:00:00.000Z',
				updated_at: '2026-01-01T10:00:00.000Z',
				deleted_at: null,
			},
		];

		const incoming = sanitizeIncomingItems(
			[
				{
					id,
					patente: 'D001BGA',
					country: 'REINO DE ESPAÑA',
					lat: -34.603722,
					lon: -58.381592,
					date: '2026-01-01T10:00:00.000Z',
					updatedAt: '2026-01-01T10:00:00.000Z',
				},
			],
			NOW
		);

		const result = mergeSyncState(existing, incoming, [], NOW);
		expect(result.changed).toBe(false);
		expect(result.activeItems).toHaveLength(1);
	});

	it('resolves edit conflicts using Last-Write-Wins', () => {
		const existing: PatenteRow[] = [
			{
				user_id: 'u1',
				item_id: 'id-1',
				patente: 'D001BGA',
				country: 'REINO DE ESPAÑA',
				lat: -34.6,
				lon: -58.3,
				date: '2026-01-01T10:00:00.000Z',
				updated_at: '2026-01-02T10:00:00.000Z',
				deleted_at: null,
			},
		];

		// Older edit is ignored, newer edit wins
		const incoming = sanitizeIncomingItems(
			[
				{
					id: 'id-1',
					patente: 'D002BGA',
					country: 'REINO DE ESPAÑA',
					lat: -34.7,
					lon: -58.4,
					date: '2026-01-01T10:00:00.000Z',
					updatedAt: '2026-01-03T10:00:00.000Z',
				},
			],
			NOW
		);

		const result = mergeSyncState(existing, incoming, [], NOW);
		expect(result.changed).toBe(true);
		expect(result.stats.updated).toBe(1);
		expect(result.activeItems[0].patente).toBe('D002BGA');
		expect(result.activeItems[0].lat).toBe(-34.7);
	});

	it('propagates tombstones and prevents resurrection by stale devices', () => {
		const existing: PatenteRow[] = [
			{
				user_id: 'u1',
				item_id: 'id-1',
				patente: 'D001BGA',
				country: 'REINO DE ESPAÑA',
				lat: -34.6,
				lon: -58.3,
				date: '2026-01-01T10:00:00.000Z',
				updated_at: '2026-01-01T10:00:00.000Z',
				deleted_at: null,
			},
		];

		const tombstones = sanitizeIncomingTombstones(
			[{ id: 'id-1', deletedAt: '2026-01-05T12:00:00.000Z' }],
			NOW
		);
		const afterDelete = mergeSyncState(existing, [], tombstones, NOW);
		expect(afterDelete.changed).toBe(true);
		expect(afterDelete.stats.deleted).toBe(1);
		expect(afterDelete.activeItems).toHaveLength(0);

		// Stale device still holding old item tries to sync it back -> stays deleted
		const deletedRow: PatenteRow = {
			...existing[0],
			...afterDelete.upserts[0],
			user_id: 'u1',
		};
		const staleResult = mergeSyncState(
			[deletedRow],
			[
				{
					id: 'id-1',
					patente: 'D001BGA',
					country: 'REINO DE ESPAÑA',
					lat: -34.6,
					lon: -58.3,
					date: '2026-01-01T10:00:00.000Z',
					updatedAt: '2026-01-01T10:00:00.000Z',
				},
			],
			[],
			NOW
		);
		expect(staleResult.changed).toBe(false);
		expect(staleResult.activeItems).toHaveLength(0);
	});

	it('backfills missing country on existing rows without overwriting newer fields', () => {
		const existing: PatenteRow[] = [
			{
				user_id: 'u1',
				item_id: 'id-1',
				patente: 'D001BGA',
				country: null,
				lat: -34.6,
				lon: -58.3,
				date: '2026-01-01T10:00:00.000Z',
				updated_at: '2026-01-02T10:00:00.000Z',
				deleted_at: null,
			},
		];
		const result = mergeSyncState(
			existing,
			[
				{
					id: 'id-1',
					patente: 'D001BGA',
					country: 'REINO DE ESPAÑA',
					lat: -34.6,
					lon: -58.3,
					date: '2026-01-01T10:00:00.000Z',
					updatedAt: '2026-01-01T10:00:00.000Z',
				},
			],
			[],
			NOW
		);
		expect(result.changed).toBe(true);
		expect(result.activeItems[0].country).toBe('REINO DE ESPAÑA');
	});

	it('rejects oversized or malformed payloads', () => {
		expect(() => sanitizeIncomingItems('nope', NOW)).toThrow('items must be an array');
		expect(() => sanitizeIncomingTombstones('nope', NOW)).toThrow('tombstones must be an array');
		const huge = Array.from({ length: 5001 }, () => ({}));
		expect(() => sanitizeIncomingItems(huge, NOW)).toThrow('max 5000');
	});

	it('sanitizes, persists, updates, and backfills carMake and carModel', () => {
		const incoming = sanitizeIncomingItems(
			[
				{
					id: 'car-1',
					patente: 'C013CYA',
					country: 'CONFEDERACIÓN SUIZA',
					carMake: '  Chevrolet  ',
					carModel: '  Cruze  ',
					lat: -34.6,
					lon: -58.4,
					date: '2026-01-01T10:00:00.000Z',
				},
				{
					id: 'car-2',
					patente: 'D001BGA',
					country: 'REINO DE ESPAÑA',
					carMake: '   ',
					carModel: 'A'.repeat(120),
					lat: -34.61,
					lon: -58.41,
					date: '2026-01-01T11:00:00.000Z',
				},
			],
			NOW
		);

		expect(incoming[0].carMake).toBe('Chevrolet');
		expect(incoming[0].carModel).toBe('Cruze');
		expect(incoming[1].carMake).toBeNull();
		expect(incoming[1].carModel).toHaveLength(80);

		const created = mergeSyncState([], incoming, [], NOW);
		expect(created.activeItems[0].carMake).toBe('Chevrolet');
		expect(created.activeItems[0].carModel).toBe('Cruze');

		// LWW update preserves existing carMake/carModel if incoming omits them
		const existing: PatenteRow[] = [
			{
				user_id: 'u1',
				item_id: 'car-1',
				patente: 'C013CYA',
				country: 'CONFEDERACIÓN SUIZA',
				car_make: 'Chevrolet',
				car_model: 'Cruze',
				lat: -34.6,
				lon: -58.4,
				date: '2026-01-01T10:00:00.000Z',
				updated_at: '2026-01-02T10:00:00.000Z',
				deleted_at: null,
			},
		];
		const updated = mergeSyncState(
			existing,
			[
				{
					id: 'car-1',
					patente: 'C013CYA',
					country: 'CONFEDERACIÓN SUIZA',
					lat: -34.62,
					lon: -58.42,
					date: '2026-01-01T10:00:00.000Z',
					updatedAt: '2026-01-03T10:00:00.000Z',
				},
			],
			[],
			NOW
		);
		expect(updated.changed).toBe(true);
		expect(updated.activeItems[0].carMake).toBe('Chevrolet');
		expect(updated.activeItems[0].carModel).toBe('Cruze');

		// Backfills missing carMake/carModel on older rows even with older timestamp
		const missingCarRow: PatenteRow[] = [
			{
				user_id: 'u1',
				item_id: 'car-3',
				patente: 'D001BGA',
				country: 'REINO DE ESPAÑA',
				car_make: null,
				car_model: null,
				lat: -34.6,
				lon: -58.4,
				date: '2026-01-01T10:00:00.000Z',
				updated_at: '2026-01-05T10:00:00.000Z',
				deleted_at: null,
			},
		];
		const backfilled = mergeSyncState(
			missingCarRow,
			[
				{
					id: 'car-3',
					patente: 'D001BGA',
					country: 'REINO DE ESPAÑA',
					carMake: 'Toyota',
					carModel: 'Corolla',
					lat: -34.6,
					lon: -58.4,
					date: '2026-01-01T10:00:00.000Z',
					updatedAt: '2026-01-01T10:00:00.000Z',
				},
			],
			[],
			NOW
		);
		expect(backfilled.changed).toBe(true);
		expect(backfilled.activeItems[0].carMake).toBe('Toyota');
		expect(backfilled.activeItems[0].carModel).toBe('Corolla');
	});
});
