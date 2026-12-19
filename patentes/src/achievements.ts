/**
 * Server-side achievements, backtracking, leaderboard scoring, and invite code generator
 * for Patentes Diplomáticas (Saul).
 */

export interface AchievementItemInput {
	patente: string;
	carMake?: string | null;
	carModel?: string | null;
	date: string;
}

export interface BacktrackedAchievement {
	achievementId: string;
	unlockedAt: string;
}

export interface LeaderboardMetrics {
	totalCaptures: number;
	uniquePlates: number;
	uniqueCountries: number;
	uniqueOrgs: number;
	chiefCount: number;
	achievementCount: number;
	points: number;
}

// Country code -> { iso2, continent } mirroring web/assets/scripts/patentes/data/flags.js
const COUNTRY_META: Record<string, { iso2: string | null; continent: string | null }> = {
	AA: { iso2: 'va', continent: 'Europa' },
	AC: { iso2: 'de', continent: 'Europa' },
	AD: { iso2: 'ao', continent: 'África' },
	AE: { iso2: 'sa', continent: 'Asia' },
	AF: { iso2: 'dz', continent: 'África' },
	AG: { iso2: 'am', continent: 'Asia' },
	AH: { iso2: 'au', continent: 'Oceanía' },
	AI: { iso2: 'at', continent: 'Europa' },
	AJ: { iso2: 'by', continent: 'Europa' },
	AK: { iso2: 'be', continent: 'Europa' },
	AL: { iso2: 'bo', continent: 'América' },
	AM: { iso2: 'br', continent: 'América' },
	AN: { iso2: 'bg', continent: 'Europa' },
	AO: { iso2: 'ca', continent: 'América' },
	AP: { iso2: 'cz', continent: 'Europa' },
	AQ: { iso2: 'cl', continent: 'América' },
	AR: { iso2: 'cn', continent: 'Asia' },
	AS: { iso2: 'co', continent: 'América' },
	AT: { iso2: 'cd', continent: 'África' },
	AU: { iso2: 'kr', continent: 'Asia' },
	AV: { iso2: 'cr', continent: 'América' },
	AW: { iso2: 'hr', continent: 'Europa' },
	AX: { iso2: 'cu', continent: 'América' },
	AY: { iso2: 'dk', continent: 'Europa' },
	AZ: { iso2: 'do', continent: 'América' },
	BA: { iso2: 'ec', continent: 'América' },
	BB: { iso2: 'eg', continent: 'África' },
	BC: { iso2: 'sv', continent: 'América' },
	BD: { iso2: 'ae', continent: 'Asia' },
	BE: { iso2: 'sk', continent: 'Europa' },
	BF: { iso2: 'si', continent: 'Europa' },
	BG: { iso2: 'es', continent: 'Europa' },
	BH: { iso2: 'us', continent: 'América' },
	BI: { iso2: 'ph', continent: 'Asia' },
	BJ: { iso2: 'fi', continent: 'Europa' },
	BK: { iso2: 'fr', continent: 'Europa' },
	BL: { iso2: 'gr', continent: 'Europa' },
	BM: { iso2: 'gt', continent: 'América' },
	BN: { iso2: 'ht', continent: 'América' },
	BO: { iso2: 'hn', continent: 'América' },
	BP: { iso2: 'hu', continent: 'Europa' },
	BQ: { iso2: 'in', continent: 'Asia' },
	BR: { iso2: 'id', continent: 'Asia' },
	BS: { iso2: 'ir', continent: 'Asia' },
	BT: { iso2: 'ie', continent: 'Europa' },
	BU: { iso2: 'il', continent: 'Asia' },
	BV: { iso2: 'it', continent: 'Europa' },
	BW: { iso2: 'jp', continent: 'Asia' },
	BX: { iso2: 'kw', continent: 'Asia' },
	BY: { iso2: 'lb', continent: 'Asia' },
	BZ: { iso2: 'ly', continent: 'África' },
	CB: { iso2: 'my', continent: 'Asia' },
	CC: { iso2: 'mt', continent: 'Europa' },
	CD: { iso2: 'ma', continent: 'África' },
	CE: { iso2: 'mx', continent: 'América' },
	CF: { iso2: 'ni', continent: 'América' },
	CG: { iso2: 'ng', continent: 'África' },
	CH: { iso2: 'no', continent: 'Europa' },
	CI: { iso2: 'nz', continent: 'Oceanía' },
	CJ: { iso2: 'nl', continent: 'Europa' },
	CK: { iso2: 'pk', continent: 'Asia' },
	CL: { iso2: 'pa', continent: 'América' },
	CM: { iso2: 'py', continent: 'América' },
	CN: { iso2: 'pe', continent: 'América' },
	CO: { iso2: 'pl', continent: 'Europa' },
	CP: { iso2: 'pt', continent: 'Europa' },
	CQ: { iso2: 'gb', continent: 'Europa' },
	CR: { iso2: 'ro', continent: 'Europa' },
	CS: { iso2: 'ru', continent: 'Europa' },
	CU: { iso2: 'rs', continent: 'Europa' },
	CV: { iso2: 'sy', continent: 'Asia' },
	CW: { iso2: 'za', continent: 'África' },
	CX: { iso2: 'se', continent: 'Europa' },
	CY: { iso2: 'ch', continent: 'Europa' },
	CZ: { iso2: 'th', continent: 'Asia' },
	DA: { iso2: 'tn', continent: 'África' },
	DB: { iso2: 'tr', continent: 'Asia' },
	DC: { iso2: 'ua', continent: 'Europa' },
	DD: { iso2: 'uy', continent: 'América' },
	DE: { iso2: 've', continent: 'América' },
	DF: { iso2: 'vn', continent: 'Asia' },
	DG: { iso2: 'eu', continent: 'Europa' },
	DH: { iso2: null, continent: null },
	DI: { iso2: 'ps', continent: 'Asia' },
	DJ: { iso2: 'az', continent: 'Asia' },
	DK: { iso2: 'ge', continent: 'Europa' },
	DL: { iso2: 'qa', continent: 'Asia' },
	DM: { iso2: 'me', continent: 'Europa' },
	XA: { iso2: 'jp', continent: 'Asia' },
};

const BRAND_ORIGIN_ISO2: Record<string, string> = {
	acura: 'jp',
	'alfa romeo': 'it',
	'aston martin': 'gb',
	audi: 'de',
	baic: 'cn',
	bentley: 'gb',
	bmw: 'de',
	byd: 'cn',
	cadillac: 'us',
	changan: 'cn',
	chery: 'cn',
	chevrolet: 'us',
	chrysler: 'us',
	'citroën': 'fr',
	citroen: 'fr',
	coradir: 'ar',
	cupra: 'es',
	dacia: 'ro',
	dfsk: 'cn',
	dodge: 'us',
	ds: 'fr',
	ferrari: 'it',
	fiat: 'it',
	ford: 'us',
	foton: 'cn',
	geely: 'cn',
	genesis: 'kr',
	gmc: 'us',
	'great wall': 'cn',
	gwm: 'cn',
	haval: 'cn',
	honda: 'jp',
	hyundai: 'kr',
	infiniti: 'jp',
	isuzu: 'jp',
	jac: 'cn',
	jaguar: 'gb',
	jeep: 'us',
	jetour: 'cn',
	kia: 'kr',
	lamborghini: 'it',
	'land rover': 'gb',
	lexus: 'jp',
	lifan: 'cn',
	lincoln: 'us',
	mahindra: 'in',
	maserati: 'it',
	mazda: 'jp',
	'mercedes-benz': 'de',
	mercedes: 'de',
	mg: 'cn',
	mini: 'gb',
	mitsubishi: 'jp',
	nissan: 'jp',
	opel: 'de',
	peugeot: 'fr',
	polestar: 'se',
	porsche: 'de',
	ram: 'us',
	renault: 'fr',
	'rolls-royce': 'gb',
	seat: 'es',
	shineray: 'cn',
	skoda: 'cz',
	smart: 'de',
	ssangyong: 'kr',
	subaru: 'jp',
	suzuki: 'jp',
	tesla: 'us',
	toyota: 'jp',
	volkswagen: 'de',
	vw: 'de',
	volvo: 'se',
};

const ALL_CONTINENTS = new Set(['América', 'Europa', 'Asia', 'África', 'Oceanía']);
const ALL_CATEGORIES = new Set(['D', 'C', 'I', 'A', 'M']);
export const MERCOSUR_CODES = ['AM', 'CM', 'DD', 'AL'];
export const ARGENTINE_MADE_MODELS = new Set([
	'cruze',
	'cronos',
	'hilux',
	'sw4',
	'amarok',
	'taos',
	'ranger',
	'208',
	'partner',
	'berlingo',
	'kangoo',
	'sandero',
	'sandero stepway',
	'logan',
	'alaskan',
	'frontier',
	'tracker',
	'hiace',
	'sprinter',
	'vito',
	'tito',
	'tita',
	'siena',
	'grand siena',
	'palio',
	'focus',
	'suran',
	'fluence',
]);

function getArgentinaDateParts(iso: string): { dateKey: string; hour: number } | null {
	const ms = Date.parse(iso);
	if (!Number.isFinite(ms)) return null;
	// Argentina is UTC-3 year-round (no DST)
	const ar = new Date(ms - 3 * 3600 * 1000);
	const y = ar.getUTCFullYear();
	const m = String(ar.getUTCMonth() + 1).padStart(2, '0');
	const d = String(ar.getUTCDate()).padStart(2, '0');
	return { dateKey: `${y}-${m}-${d}`, hour: ar.getUTCHours() };
}

function isArgentineMadeModel(carModel: string | null | undefined): boolean {
	if (!carModel) return false;
	return ARGENTINE_MADE_MODELS.has(carModel.trim().toLowerCase());
}

export function isOrgCode(code: string): boolean {
	const clean = String(code || '').trim().toUpperCase();
	return clean === 'DH' || clean.startsWith('R') || clean.startsWith('S') || clean.startsWith('X');
}

export function extractCountryCode(patente: string): string | null {
	const clean = String(patente || '').trim().toUpperCase();
	if (/^[A-Z]{2}$/.test(clean)) return clean;
	if (/^[A-Z]\d{3}[A-Z]{3}$/.test(clean)) return clean.substring(4, 6);
	return null;
}

/**
 * Generate a human-readable yet unguessable invite code: `<slug>-<6 random alphanumeric>`.
 */
export function generateInviteCode(groupName: string): string {
	const slug = String(groupName || '')
		.normalize('NFD')
		.replace(/[\u0300-\u036f]/g, '')
		.toLowerCase()
		.replace(/[^a-z0-9]+/g, '-')
		.replace(/^-+|-+$/g, '')
		.slice(0, 20)
		.replace(/-+$/g, '');

	const base = slug || 'grupo';
	const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
	const bytes = new Uint8Array(6);
	crypto.getRandomValues(bytes);
	let suffix = '';
	for (let i = 0; i < bytes.length; i++) {
		suffix += alphabet[bytes[i] % alphabet.length];
	}
	return `${base}-${suffix}`;
}

function isPatriotMatch(countryCode: string | null, carMake: string | null | undefined): boolean {
	if (!countryCode || !carMake) return false;
	const meta = COUNTRY_META[countryCode];
	if (!meta?.iso2) return false;
	const origin = BRAND_ORIGIN_ISO2[carMake.trim().toLowerCase()];
	return Boolean(origin && origin === meta.iso2);
}

/**
 * Replay active captures chronologically to determine the exact timestamp
 * when each achievement was first unlocked.
 */
export function computeBacktrackedAchievements(items: AchievementItemInput[]): BacktrackedAchievement[] {
	const sorted = [...items].sort((a, b) => (Date.parse(a.date) || 0) - (Date.parse(b.date) || 0));

	const unlocked = new Map<string, string>();
	const seenPlates = new Set<string>();
	const seenContinents = new Set<string>();
	const seenCountries = new Set<string>();
	const seenEuropeanCountries = new Set<string>();
	const seenCategories = new Set<string>();
	const capturesPerDay = new Map<string, number>();

	const record = (id: string, date: string) => {
		if (!unlocked.has(id)) {
			unlocked.set(id, date);
		}
	};

	for (const item of sorted) {
		const plate = String(item.patente || '').trim().toUpperCase();
		if (!plate) continue;
		const ts = item.date || new Date().toISOString();
		const code = extractCountryCode(plate);

		if (/^[A-Z]\d{3}[A-Z]{2}A$/.test(plate)) {
			record('embajador', ts);
		}
		if (code === 'AA' || code === 'CC') {
			record('reliquia', ts);
		}
		if (plate.startsWith('I') || (code && isOrgCode(code))) {
			record('multilateral', ts);
		}
		if (seenPlates.has(plate)) {
			record('dejavu', ts);
		} else {
			seenPlates.add(plate);
		}
		if (plate.length === 7 && ALL_CATEGORIES.has(plate.charAt(0))) {
			seenCategories.add(plate.charAt(0));
			if (seenCategories.size >= ALL_CATEGORIES.size) {
				record('fullhouse', ts);
			}
		}
		if (code && COUNTRY_META[code]) {
			const meta = COUNTRY_META[code];
			if (!isOrgCode(code)) {
				seenCountries.add(code);
				if (seenCountries.size >= 10) record('hito_turista', ts);
				if (seenCountries.size >= 25) record('hito_consul', ts);
				if (seenCountries.size >= 50) record('hito_canciller', ts);
				if (meta.continent === 'Europa') {
					seenEuropeanCountries.add(code);
					if (seenEuropeanCountries.size >= 10) record('eurotrip', ts);
				}
			}
			if (MERCOSUR_CODES.every((c) => seenCountries.has(c))) {
				record('mercosur', ts);
			}
			if (meta.continent) {
				seenContinents.add(meta.continent);
				if (seenContinents.size >= ALL_CONTINENTS.size) {
					record('vuelta', ts);
				}
			}
		}
		if (isPatriotMatch(code, item.carMake)) {
			record('patriota', ts);
		}
		if (isArgentineMadeModel(item.carModel)) {
			record('industria_nacional', ts);
		}

		const arParts = getArgentinaDateParts(ts);
		if (arParts) {
			if (arParts.hour >= 0 && arParts.hour < 6) {
				record('buho', ts);
			}
			const nextCount = (capturesPerDay.get(arParts.dateKey) || 0) + 1;
			capturesPerDay.set(arParts.dateKey, nextCount);
			if (nextCount >= 3) {
				record('cumbre_express', ts);
			}
		}
	}

	return Array.from(unlocked.entries()).map(([achievementId, unlockedAt]) => ({
		achievementId,
		unlockedAt,
	}));
}

/**
 * Compute leaderboard metrics and total score for a user's active captures.
 * Never includes GPS coordinates.
 */
export function computeLeaderboardMetrics(
	items: AchievementItemInput[],
	achievementCount: number
): LeaderboardMetrics {
	const uniquePlates = new Set<string>();
	const uniqueCountries = new Set<string>();
	const uniqueOrgs = new Set<string>();
	let chiefCount = 0;
	let reliquiaCount = 0;
	let patriotCount = 0;

	for (const item of items) {
		const plate = String(item.patente || '').trim().toUpperCase();
		if (!plate) continue;
		uniquePlates.add(plate);

		const code = extractCountryCode(plate);
		if (code) {
			if (isOrgCode(code)) uniqueOrgs.add(code);
			else uniqueCountries.add(code);
			if (code === 'AA' || code === 'CC') reliquiaCount++;
		}

		if (/^[A-Z]\d{3}[A-Z]{2}A$/.test(plate)) {
			chiefCount++;
		}
		if (isPatriotMatch(code, item.carMake)) {
			patriotCount++;
		}
	}

	const totalCaptures = items.length;
	const points =
		uniqueCountries.size * 10 +
		uniqueOrgs.size * 10 +
		totalCaptures +
		chiefCount * 5 +
		reliquiaCount * 15 +
		patriotCount * 5;

	return {
		totalCaptures,
		uniquePlates: uniquePlates.size,
		uniqueCountries: uniqueCountries.size,
		uniqueOrgs: uniqueOrgs.size,
		chiefCount,
		achievementCount,
		points,
	};
}
