export interface PatenteRow {
	user_id: string;
	item_id: string;
	patente: string;
	country: string | null;
	car_make?: string | null;
	car_model?: string | null;
	lat: number;
	lon: number;
	date: string;
	updated_at: string;
	deleted_at: string | null;
}

export interface IncomingPatenteItem {
	id: string;
	patente: string;
	country?: string | null;
	carMake?: string | null;
	carModel?: string | null;
	lat: number;
	lon: number;
	date: string;
	updatedAt?: string;
}

export interface IncomingTombstone {
	id: string;
	deletedAt: string;
}

export interface SyncItemOutput {
	id: string;
	patente: string;
	country: string | null;
	carMake: string | null;
	carModel: string | null;
	lat: number;
	lon: number;
	date: string;
	updatedAt: string;
}

export interface UpsertRecord {
	item_id: string;
	patente: string;
	country: string | null;
	car_make: string | null;
	car_model: string | null;
	lat: number;
	lon: number;
	date: string;
	updated_at: string;
	deleted_at: string | null;
}

export interface MergeResult {
	upserts: UpsertRecord[];
	activeItems: SyncItemOutput[];
	changed: boolean;
	stats: {
		added: number;
		updated: number;
		deleted: number;
		total: number;
	};
}

function parseIsoMs(iso: unknown, fallbackMs: number): { iso: string; ms: number } {
	if (typeof iso === 'string' && iso.trim()) {
		const parsed = Date.parse(iso);
		if (Number.isFinite(parsed)) {
			return { iso: new Date(parsed).toISOString(), ms: parsed };
		}
	}
	return { iso: new Date(fallbackMs).toISOString(), ms: fallbackMs };
}

export function sanitizeIncomingItems(rawItems: unknown, nowIso: string): IncomingPatenteItem[] {
	if (!Array.isArray(rawItems)) {
		throw new Error('items must be an array');
	}
	if (rawItems.length > 5000) {
		throw new Error('Too many items in single sync payload (max 5000)');
	}
	const nowMs = Date.parse(nowIso);
	const sanitized: IncomingPatenteItem[] = [];

	for (const entry of rawItems) {
		if (!entry || typeof entry !== 'object') continue;
		const obj = entry as Record<string, unknown>;
		const id = typeof obj.id === 'string' ? obj.id.trim() : '';
		const patente = typeof obj.patente === 'string' ? obj.patente.trim().toUpperCase() : '';
		const lat = typeof obj.lat === 'number' ? obj.lat : Number(obj.lat);
		const lon = typeof obj.lon === 'number' ? obj.lon : Number(obj.lon);
		if (!id || id.length > 160 || !patente || patente.length > 32) continue;
		if (!Number.isFinite(lat) || !Number.isFinite(lon)) continue;

		const dateParsed = parseIsoMs(obj.date, nowMs);
		const updatedParsed = parseIsoMs(obj.updatedAt ?? obj.date, dateParsed.ms);
		const country =
			typeof obj.country === 'string' && obj.country.trim()
				? obj.country.trim().slice(0, 120)
				: null;
		const carMake =
			typeof obj.carMake === 'string' && obj.carMake.trim()
				? obj.carMake.trim().slice(0, 80)
				: null;
		const carModel =
			typeof obj.carModel === 'string' && obj.carModel.trim()
				? obj.carModel.trim().slice(0, 80)
				: null;

		sanitized.push({
			id,
			patente,
			country,
			carMake,
			carModel,
			lat,
			lon,
			date: dateParsed.iso,
			updatedAt: updatedParsed.iso,
		});
	}

	return sanitized;
}

export function sanitizeIncomingTombstones(
	rawTombstones: unknown,
	nowIso: string
): IncomingTombstone[] {
	if (rawTombstones === undefined || rawTombstones === null) {
		return [];
	}
	if (!Array.isArray(rawTombstones)) {
		throw new Error('tombstones must be an array');
	}
	if (rawTombstones.length > 5000) {
		throw new Error('Too many tombstones in single sync payload (max 5000)');
	}
	const nowMs = Date.parse(nowIso);
	const sanitized: IncomingTombstone[] = [];

	for (const entry of rawTombstones) {
		if (!entry || typeof entry !== 'object') continue;
		const obj = entry as Record<string, unknown>;
		const id = typeof obj.id === 'string' ? obj.id.trim() : '';
		if (!id || id.length > 160) continue;
		const deletedParsed = parseIsoMs(obj.deletedAt, nowMs);
		sanitized.push({ id, deletedAt: deletedParsed.iso });
	}

	return sanitized;
}

/**
 * Deterministic union + Last-Write-Wins + Tombstone merge.
 */
export function mergeSyncState(
	existingRows: PatenteRow[],
	incomingItems: IncomingPatenteItem[],
	incomingTombstones: IncomingTombstone[],
	nowIso: string
): MergeResult {
	const state = new Map<string, UpsertRecord>();
	for (const row of existingRows) {
		state.set(row.item_id, {
			item_id: row.item_id,
			patente: row.patente,
			country: row.country ?? null,
			car_make: row.car_make ?? null,
			car_model: row.car_model ?? null,
			lat: row.lat,
			lon: row.lon,
			date: row.date,
			updated_at: row.updated_at,
			deleted_at: row.deleted_at ?? null,
		});
	}

	const tombstoneMap = new Map<string, number>();
	for (const t of incomingTombstones) {
		const ms = Date.parse(t.deletedAt);
		const prev = tombstoneMap.get(t.id);
		if (prev === undefined || ms > prev) {
			tombstoneMap.set(t.id, ms);
		}
	}

	const dirtyIds = new Set<string>();
	let added = 0;
	let updated = 0;
	let deleted = 0;

	for (const item of incomingItems) {
		const itemUpdatedMs = Date.parse(item.updatedAt || item.date || nowIso);
		const tombMs = tombstoneMap.get(item.id);
		if (tombMs !== undefined && tombMs >= itemUpdatedMs) {
			continue;
		}

		const existing = state.get(item.id);
		if (!existing) {
			state.set(item.id, {
				item_id: item.id,
				patente: item.patente,
				country: item.country ?? null,
				car_make: item.carMake ?? null,
				car_model: item.carModel ?? null,
				lat: item.lat,
				lon: item.lon,
				date: item.date,
				updated_at: item.updatedAt || item.date,
				deleted_at: null,
			});
			dirtyIds.add(item.id);
			added++;
			continue;
		}

		const existingUpdatedMs = Date.parse(existing.updated_at);
		const existingDeletedMs = existing.deleted_at ? Date.parse(existing.deleted_at) : -Infinity;
		const latestExistingMs = Math.max(existingUpdatedMs, existingDeletedMs);

		if (itemUpdatedMs > latestExistingMs) {
			state.set(item.id, {
				item_id: item.id,
				patente: item.patente,
				country: item.country ?? existing.country,
				car_make: item.carMake ?? existing.car_make,
				car_model: item.carModel ?? existing.car_model,
				lat: item.lat,
				lon: item.lon,
				date: item.date,
				updated_at: item.updatedAt || item.date,
				deleted_at: null,
			});
			dirtyIds.add(item.id);
			updated++;
		} else if (!existing.deleted_at) {
			const backfillCountry = !existing.country && item.country ? item.country : existing.country;
			const backfillMake = !existing.car_make && item.carMake ? item.carMake : existing.car_make;
			const backfillModel = !existing.car_model && item.carModel ? item.carModel : existing.car_model;
			if (
				backfillCountry !== existing.country ||
				backfillMake !== existing.car_make ||
				backfillModel !== existing.car_model
			) {
				state.set(item.id, {
					...existing,
					country: backfillCountry,
					car_make: backfillMake,
					car_model: backfillModel,
				});
				dirtyIds.add(item.id);
				updated++;
			}
		}
	}

	for (const [id, tombMs] of tombstoneMap.entries()) {
		const existing = state.get(id);
		if (!existing) continue;
		const existingUpdatedMs = Date.parse(existing.updated_at);
		const existingDeletedMs = existing.deleted_at ? Date.parse(existing.deleted_at) : -Infinity;

		if (tombMs > existingUpdatedMs && (!existing.deleted_at || tombMs > existingDeletedMs)) {
			state.set(id, {
				...existing,
				deleted_at: new Date(tombMs).toISOString(),
			});
			dirtyIds.add(id);
			if (!existing.deleted_at) {
				deleted++;
			}
		}
	}

	const upserts = Array.from(dirtyIds).map((id) => state.get(id)!);
	const activeItems: SyncItemOutput[] = Array.from(state.values())
		.filter((r) => r.deleted_at === null)
		.sort((a, b) => Date.parse(a.date) - Date.parse(b.date))
		.map((r) => ({
			id: r.item_id,
			patente: r.patente,
			country: r.country,
			carMake: r.car_make,
			carModel: r.car_model,
			lat: r.lat,
			lon: r.lon,
			date: r.date,
			updatedAt: r.updated_at,
		}));

	return {
		upserts,
		activeItems,
		changed: upserts.length > 0,
		stats: {
			added,
			updated,
			deleted,
			total: activeItems.length,
		},
	};
}
