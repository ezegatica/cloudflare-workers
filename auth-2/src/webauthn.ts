import { base64UrlDecode, base64UrlEncode, randomToken, sha256Bytes } from './crypto';

export interface PasskeyDescriptor {
	id: string;
	type?: 'public-key';
	transports?: string[];
}

export interface PasskeyRegistrationPayload {
	id: string;
	rawId?: string;
	type: string;
	response: {
		clientDataJSON: string;
		attestationObject?: string;
		authenticatorData?: string;
		publicKey?: string;
		publicKeyAlgorithm?: number;
		transports?: string[];
	};
}

export interface PasskeyAuthenticationPayload {
	id: string;
	rawId?: string;
	type: string;
	response: {
		clientDataJSON: string;
		authenticatorData: string;
		signature: string;
		userHandle?: string | null;
	};
}

interface StoredPublicKey {
	spki: string;
	alg: number;
}

export function generatePasskeyRegistrationOptions(params: {
	rpName: string;
	rpID: string;
	userId: string;
	userName: string;
	userDisplayName: string;
	excludeCredentials?: PasskeyDescriptor[];
}) {
	return {
		rp: {
			name: params.rpName,
			id: params.rpID,
		},
		user: {
			id: base64UrlEncode(new TextEncoder().encode(params.userId)),
			name: params.userName,
			displayName: params.userDisplayName,
		},
		challenge: randomToken(32),
		pubKeyCredParams: [
			{ alg: -7, type: 'public-key' as const }, // ES256 (P-256)
			{ alg: -257, type: 'public-key' as const }, // RS256
		],
		timeout: 60000,
		attestation: 'none' as const,
		excludeCredentials: (params.excludeCredentials || []).map((c) => ({
			id: c.id,
			type: 'public-key' as const,
			transports: c.transports,
		})),
		authenticatorSelection: {
			residentKey: 'preferred' as const,
			userVerification: 'preferred' as const,
		},
	};
}

export function generatePasskeyAuthenticationOptions(params: {
	rpID: string;
	allowCredentials?: PasskeyDescriptor[];
}) {
	return {
		challenge: randomToken(32),
		timeout: 60000,
		rpId: params.rpID,
		allowCredentials: params.allowCredentials?.map((c) => ({
			id: c.id,
			type: 'public-key' as const,
			transports: c.transports,
		})),
		userVerification: 'preferred' as const,
	};
}

async function importSpkiPublicKey(spkiBase64Url: string, alg: number): Promise<CryptoKey> {
	const spkiBytes = base64UrlDecode(spkiBase64Url);
	if (alg === -7) {
		return crypto.subtle.importKey(
			'spki',
			spkiBytes,
			{ name: 'ECDSA', namedCurve: 'P-256' },
			false,
			['verify']
		);
	}
	if (alg === -257) {
		return crypto.subtle.importKey(
			'spki',
			spkiBytes,
			{ name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
			false,
			['verify']
		);
	}
	throw new Error(`Unsupported COSE key algorithm: ${alg}`);
}

function derEcdsaToP1363(der: Uint8Array): Uint8Array<ArrayBuffer> {
	if (der[0] !== 0x30) throw new Error('Invalid DER ECDSA signature');
	let offset = 2;
	if (der[1] & 0x80) {
		offset = 2 + (der[1] & 0x7f);
	}
	if (der[offset] !== 0x02) throw new Error('Invalid DER r integer');
	const rLen = der[offset + 1];
	const rBytes = der.slice(offset + 2, offset + 2 + rLen);
	offset = offset + 2 + rLen;

	if (der[offset] !== 0x02) throw new Error('Invalid DER s integer');
	const sLen = der[offset + 1];
	const sBytes = der.slice(offset + 2, offset + 2 + sLen);

	const out = new Uint8Array(new ArrayBuffer(64));
	const copyComponent = (src: Uint8Array, destOffset: number) => {
		const trimmed = src.length > 32 ? src.slice(src.length - 32) : src;
		out.set(trimmed, destOffset + (32 - trimmed.length));
	};
	copyComponent(rBytes, 0);
	copyComponent(sBytes, 32);
	return out;
}

function parseClientData(
	clientDataB64: string,
	expectedType: 'webauthn.create' | 'webauthn.get',
	expectedChallenge: string,
	expectedOrigin: string
): Uint8Array<ArrayBuffer> {
	const bytes = base64UrlDecode(clientDataB64);
	const parsed = JSON.parse(new TextDecoder().decode(bytes)) as {
		type?: string;
		challenge?: string;
		origin?: string;
	};
	if (parsed.type !== expectedType) {
		throw new Error(`Unexpected WebAuthn type: ${parsed.type}`);
	}
	if (parsed.challenge !== expectedChallenge) {
		throw new Error('WebAuthn challenge mismatch');
	}
	if (parsed.origin !== expectedOrigin) {
		throw new Error(`WebAuthn origin mismatch: ${parsed.origin} !== ${expectedOrigin}`);
	}
	return bytes;
}

async function parseAndVerifyAuthData(authDataB64: string, expectedRPID: string) {
	const authData = base64UrlDecode(authDataB64);
	if (authData.length < 37) {
		throw new Error('AuthenticatorData too short');
	}

	const expectedRpHash = await sha256Bytes(expectedRPID);
	for (let i = 0; i < 32; i++) {
		if (authData[i] !== expectedRpHash[i]) {
			throw new Error('RP ID hash mismatch');
		}
	}

	const flags = authData[32];
	const userPresent = Boolean(flags & 0x01);
	if (!userPresent) {
		throw new Error('User presence flag not set');
	}

	const backupEligible = Boolean(flags & 0x08);
	const backedUp = Boolean(flags & 0x10);
	const counter =
		((authData[33] << 24) |
			(authData[34] << 16) |
			(authData[35] << 8) |
			authData[36]) >>>
		0;

	return {
		authData,
		counter,
		backedUp,
		deviceType: backupEligible ? ('multiDevice' as const) : ('singleDevice' as const),
	};
}

export async function verifyPasskeyRegistration(params: {
	response: PasskeyRegistrationPayload;
	expectedChallenge: string;
	expectedOrigin: string;
	expectedRPID: string;
}) {
	const { response } = params;
	parseClientData(
		response.response.clientDataJSON,
		'webauthn.create',
		params.expectedChallenge,
		params.expectedOrigin
	);

	if (!response.response.authenticatorData || !response.response.publicKey) {
		throw new Error('authenticatorData and publicKey are required in registration response');
	}

	const alg = response.response.publicKeyAlgorithm ?? -7;
	await importSpkiPublicKey(response.response.publicKey, alg);

	const { counter, backedUp, deviceType } = await parseAndVerifyAuthData(
		response.response.authenticatorData,
		params.expectedRPID
	);

	const serializedKey: StoredPublicKey = {
		spki: response.response.publicKey,
		alg,
	};

	return {
		verified: true as const,
		credentialId: response.id,
		publicKeySerialized: JSON.stringify(serializedKey),
		counter,
		deviceType,
		backedUp,
		transports: response.response.transports || [],
	};
}

export async function verifyPasskeyAuthentication(params: {
	response: PasskeyAuthenticationPayload;
	expectedChallenge: string;
	expectedOrigin: string;
	expectedRPID: string;
	storedPublicKey: string;
	storedCounter: number;
}) {
	const { response } = params;
	const clientDataBytes = parseClientData(
		response.response.clientDataJSON,
		'webauthn.get',
		params.expectedChallenge,
		params.expectedOrigin
	);

	const { authData, counter, backedUp } = await parseAndVerifyAuthData(
		response.response.authenticatorData,
		params.expectedRPID
	);

	if (counter !== 0 && params.storedCounter !== 0 && counter <= params.storedCounter) {
		throw new Error('Authenticator counter did not increment (possible replay)');
	}

	const parsedKey = JSON.parse(params.storedPublicKey) as StoredPublicKey;
	const cryptoKey = await importSpkiPublicKey(parsedKey.spki, parsedKey.alg);

	const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataBytes));
	const signedData = new Uint8Array(new ArrayBuffer(authData.length + clientDataHash.length));
	signedData.set(authData, 0);
	signedData.set(clientDataHash, authData.length);

	const rawSig = base64UrlDecode(response.response.signature);
	let verified = false;
	if (parsedKey.alg === -7) {
		const p1363Sig = rawSig.length === 64 ? rawSig : derEcdsaToP1363(rawSig);
		verified = await crypto.subtle.verify(
			{ name: 'ECDSA', hash: 'SHA-256' },
			cryptoKey,
			p1363Sig,
			signedData
		);
	} else if (parsedKey.alg === -257) {
		verified = await crypto.subtle.verify(
			'RSASSA-PKCS1-v1_5',
			cryptoKey,
			rawSig,
			signedData
		);
	}

	return {
		verified,
		newCounter: counter,
		backedUp,
	};
}
