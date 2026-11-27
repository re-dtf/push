import { createPrivateKey, createSign } from 'node:crypto';
import type { PushPayload } from './format.ts';

const OAUTH_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const FCM_SCOPE = 'https://www.googleapis.com/auth/firebase.messaging';
const ANDROID_TTL = '86400s';
const DEFAULT_TOKEN_TTL_MS = 55 * 60 * 1000;
const MIN_TOKEN_TTL_MS = 30_000;
const REQUEST_TIMEOUT_MS = 10_000;
const RETRYABLE_STATUSES = new Set([429, 500, 502, 503, 504]);
const DEFAULT_RETRY_DELAY_MS = 1_000;
const MAX_RETRY_DELAY_MS = 10_000;

export interface ServiceAccount {
	project_id: string;
	client_email: string;
	private_key: string;
}

export interface FcmSendResult {
	ok: boolean;
	unregistered: boolean;
	status: number;
	errorCode?: string;
	/** Есть только при 429 и 5xx: через сколько повторить. Повтор делает отправитель, вне слота параллелизма */
	retryAfterMs?: number;
}

export interface FcmClientOptions {
	fetchImpl?: typeof fetch;
	now?: () => number;
	tokenTtlMs?: number;
}

function base64urlJson(value: unknown): string {
	return Buffer.from(JSON.stringify(value)).toString('base64url');
}

/** Подпись JWT RS256 для обмена на OAuth2 access_token Google без внешних библиотек */
export function createSignedJwt(account: ServiceAccount, nowSec: number): string {
	const header = base64urlJson({ alg: 'RS256', typ: 'JWT' });
	const claim = base64urlJson({
		iss: account.client_email,
		scope: FCM_SCOPE,
		aud: OAUTH_TOKEN_URL,
		iat: nowSec,
		exp: nowSec + 3600
	});
	const unsigned = `${header}.${claim}`;
	const signer = createSign('RSA-SHA256');
	signer.update(unsigned);
	const signature = signer.sign(account.private_key, 'base64url');
	return `${unsigned}.${signature}`;
}

export function parseServiceAccount(raw: string): ServiceAccount {
	const parsed = JSON.parse(raw) as Record<string, unknown>;
	if (
		typeof parsed.project_id !== 'string' ||
		!parsed.project_id ||
		typeof parsed.client_email !== 'string' ||
		!parsed.client_email ||
		typeof parsed.private_key !== 'string' ||
		!parsed.private_key
	) {
		throw new Error('Invalid Firebase service account JSON: missing project_id, client_email, or private_key');
	}
	// Проверяем валидность PEM-ключа сразу на старте, а не при первом пуше
	try {
		createPrivateKey(parsed.private_key);
	} catch {
		throw new Error('Invalid Firebase service account JSON: malformed private_key');
	}
	return {
		project_id: parsed.project_id,
		client_email: parsed.client_email,
		private_key: parsed.private_key
	};
}

function extractFcmError(body: unknown): { statusText?: string; fcmCode?: string; message?: string } {
	if (!body || typeof body !== 'object') return {};
	const err = (body as Record<string, unknown>).error;
	if (!err || typeof err !== 'object') return {};
	const errObj = err as Record<string, unknown>;
	const statusText = typeof errObj.status === 'string' ? errObj.status : undefined;
	const message = typeof errObj.message === 'string' ? errObj.message : undefined;
	const details = Array.isArray(errObj.details) ? errObj.details : [];
	for (const item of details) {
		if (item && typeof item === 'object' && typeof (item as Record<string, unknown>).errorCode === 'string') {
			return { statusText, fcmCode: (item as Record<string, unknown>).errorCode as string, message };
		}
	}
	return { statusText, message };
}

/**
 * Помечаем токен мёртвым только при явных ошибках самого токена.
 * `SENDER_ID_MISMATCH` намеренно не удаляет токен: ошибка конфигурации ключа на VPS не должна стирать базу устройств.
 */
function isPermanentTokenError(fcmCode?: string, statusText?: string, message?: string): boolean {
	if (fcmCode === 'UNREGISTERED') return true;
	const isInvalidArg = fcmCode === 'INVALID_ARGUMENT' || statusText === 'INVALID_ARGUMENT';
	return Boolean(isInvalidArg && message && /registration token/i.test(message));
}

export class FcmClient {
	private readonly account: ServiceAccount;
	private readonly fetchImpl: typeof fetch;
	private readonly now: () => number;
	private readonly tokenTtlMs: number;
	private cachedToken: { value: string; expiresAt: number } | null = null;
	private inFlightToken: Promise<string> | null = null;

	constructor(account: ServiceAccount, options: FcmClientOptions = {}) {
		this.account = account;
		this.fetchImpl = options.fetchImpl ?? fetch;
		this.now = options.now ?? Date.now;
		this.tokenTtlMs = options.tokenTtlMs ?? DEFAULT_TOKEN_TTL_MS;
	}

	/**
	 * Возвращает кэшированный OAuth-токен. Если передан `failedToken` (после 401),
	 * сбрасывает кэш только если там всё ещё лежит тот же протухший токен.
	 */
	async getAccessToken(failedToken?: string): Promise<string> {
		if (failedToken !== undefined && this.cachedToken?.value === failedToken) {
			this.cachedToken = null;
		}
		if (this.cachedToken && this.now() < this.cachedToken.expiresAt) {
			return this.cachedToken.value;
		}
		if (this.inFlightToken) return this.inFlightToken;

		this.inFlightToken = this.fetchAccessToken().finally(() => {
			this.inFlightToken = null;
		});
		return this.inFlightToken;
	}

	private async fetchAccessToken(): Promise<string> {
		const nowMs = this.now();
		const jwt = createSignedJwt(this.account, Math.floor(nowMs / 1000));
		const body = new URLSearchParams({
			grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
			assertion: jwt
		});

		const res = await this.fetchImpl(OAUTH_TOKEN_URL, {
			method: 'POST',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
			body: body.toString(),
			redirect: 'error',
			signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
		});

		if (!res.ok) {
			await res.body?.cancel().catch(() => {});
			throw new Error(`Google OAuth HTTP ${res.status}`);
		}

		const data = (await res.json()) as { access_token?: unknown; expires_in?: unknown };
		if (typeof data.access_token !== 'string' || !data.access_token) {
			throw new Error('Google OAuth missing access_token');
		}

		const rawExpiresMs =
			typeof data.expires_in === 'number' && Number.isFinite(data.expires_in) && data.expires_in > 0
				? data.expires_in * 1000
				: null;
		const expiresInMs =
			rawExpiresMs !== null
				? Math.min(this.tokenTtlMs, rawExpiresMs, Math.max(MIN_TOKEN_TTL_MS, rawExpiresMs - 300_000))
				: this.tokenTtlMs;

		this.cachedToken = { value: data.access_token, expiresAt: nowMs + expiresInMs };
		return data.access_token;
	}

	send(deviceToken: string, payload: PushPayload): Promise<FcmSendResult> {
		return this.post(deviceToken, payload, false);
	}

	/** Пробная отправка (`validate_only`): FCM проверяет токен, но ничего не доставляет */
	validate(deviceToken: string): Promise<FcmSendResult> {
		return this.post(deviceToken, { title: 'DTF', body: 'DTF', url: '/notifications' }, true);
	}

	private async post(deviceToken: string, payload: PushPayload, validateOnly: boolean): Promise<FcmSendResult> {
		const attempt = async (failedToken?: string): Promise<{ result: FcmSendResult; usedToken: string }> => {
			const accessToken = await this.getAccessToken(failedToken);
			const url = `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(this.account.project_id)}/messages:send`;

			const res = await this.fetchImpl(url, {
				method: 'POST',
				headers: {
					Authorization: `Bearer ${accessToken}`,
					'Content-Type': 'application/json'
				},
				body: JSON.stringify({
					...(validateOnly && { validate_only: true }),
					message: {
						token: deviceToken,
						notification: {
							title: payload.title,
							body: payload.body
						},
						data: {
							url: payload.url
						},
						android: {
							priority: 'high',
							ttl: ANDROID_TTL,
							notification: {
								...(payload.channelId && { channel_id: payload.channelId }),
								...(payload.tag && { tag: payload.tag }),
								// Если в системе выбрано «Скрывать конфиденциальное», на экране блокировки текста не будет
								visibility: 'PRIVATE'
							}
						}
					}
				}),
				redirect: 'error',
				signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
			});

			if (res.ok) {
				await res.body?.cancel().catch(() => {});
				return { result: { ok: true, unregistered: false, status: res.status }, usedToken: accessToken };
			}
			const retryAfterSec = Number(res.headers.get('retry-after') ?? NaN);
			const retryAfterMs = Number.isFinite(retryAfterSec) && retryAfterSec >= 0 ? retryAfterSec * 1000 : DEFAULT_RETRY_DELAY_MS;

			let parsed: unknown;
			try {
				parsed = await res.json();
			} catch {
				parsed = undefined;
			}
			const { statusText, fcmCode, message } = extractFcmError(parsed);
			return {
				result: {
					ok: false,
					unregistered: isPermanentTokenError(fcmCode, statusText, message),
					status: res.status,
					errorCode: fcmCode ?? statusText,
					...(RETRYABLE_STATUSES.has(res.status) && { retryAfterMs: Math.min(MAX_RETRY_DELAY_MS, retryAfterMs) })
				},
				usedToken: accessToken
			};
		};

		const first = await attempt();
		return first.result.status === 401 ? (await attempt(first.usedToken)).result : first.result;
	}
}
