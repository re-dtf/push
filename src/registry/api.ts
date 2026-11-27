const MAX_BODY_BYTES = 4096;
const MAX_GONE_BODY_BYTES = 32 * 1024;
const MAX_DEVICES_PER_USER = 10;
const CHANGES_PAGE_LIMIT = 500;
export const MAX_GONE_BATCH = 50;
export const STALE_DEVICE_TTL_MS = 30 * 24 * 60 * 60 * 1000;
export const PURGE_RETENTION_MS = 14 * 24 * 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;
/**
 * Новых записей в сутки с одного клиента: IPv4 или IPv6 /64, и IPv6 /48.
 * Настоящий FCM-токен выпускается и без устройства, а со случайным userHash лимит на userHash не действует:
 * без суточного лимита один адрес за сутки занимал бы тысячи слотов каналов отправителя.
 * Запас — на CGNAT мобильных операторов, где за одним IPv4 сидят многие абоненты.
 */
export const DAILY_CREATE_LIMIT = 20;
export const DAILY_CREATE_WIDE_LIMIT = 50;

const USER_HASH_RE = /^[0-9a-f]{64}$/i;
const TOKEN_RE = /^[\x21-\x7e]{20,512}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const UINT_RE = /^\d+$/;
const ALLOWED_PLATFORMS = new Set(['android']);

const CORS_HEADERS: Record<string, string> = {
	'Access-Control-Allow-Origin': '*',
	'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
	'Access-Control-Allow-Headers': 'Content-Type',
	'Access-Control-Max-Age': '86400'
};

export interface RegistryQueryResult<T = Record<string, unknown>> {
	results: T[];
	meta?: { changes?: number };
}

export interface RegistryStatement {
	bind(...values: unknown[]): RegistryStatement;
	first<T = Record<string, unknown>>(): Promise<T | null>;
	all<T = Record<string, unknown>>(): Promise<RegistryQueryResult<T>>;
	run(): Promise<{ meta?: { changes?: number } }>;
}

export interface RegistryDatabase {
	prepare(sql: string): RegistryStatement;
	batch<T = Record<string, unknown>>(statements: RegistryStatement[]): Promise<RegistryQueryResult<T>[]>;
}

export interface RateLimiterBinding {
	limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface RegistryEnv {
	DB: RegistryDatabase;
	SENDER_SECRET?: string;
	MIRROR_SECRET?: string;
	PUBLIC_LIMITER?: RateLimiterBinding;
	/**
	 * Записи в D1 (создание, обновление, удаление) с одного клиента: IPv4 целиком, IPv6 по /64.
	 * Ниже общего потолка, иначе один адрес выбирал бы его за всех
	 */
	CLIENT_WRITE_LIMITER?: RateLimiterBinding;
	/** То же для IPv6 по /48: столько адресов провайдер выдаёт одному абоненту */
	CLIENT_WRITE_WIDE_LIMITER?: RateLimiterBinding;
	/** Общий потолок записей в D1: бережёт суточную квоту записей от атаки со множества адресов */
	WRITE_GLOBAL_LIMITER?: RateLimiterBinding;
	now?: () => number;
}

interface LimitKeys {
	host: string;
	/** Только для IPv6 */
	wide: string | null;
}

interface ChangeRow {
	id: string;
	user_hash: string;
	token: string;
	platform: string;
	types: string | null;
	updated: number;
	deleted: number | null;
}

interface ChangeBatchRow extends ChangeRow {
	maxUpdated?: number;
}

const enc = new TextEncoder();
const dec = new TextDecoder();

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: {
			'Content-Type': 'application/json; charset=utf-8',
			'Cache-Control': 'no-store',
			'X-Content-Type-Options': 'nosniff'
		}
	});
}

/**
 * Секреты сравниваем только через SHA-256: время сравнения дайджестов может выдать лишь сам дайджест,
 * а по нему случайный 256-битный секрет не восстановить. Поэтому constant-time сравнение не нужно.
 */
async function sha256Hex(value: string): Promise<string> {
	return toHex(await crypto.subtle.digest('SHA-256', enc.encode(value)));
}

function toHex(buffer: ArrayBuffer): string {
	return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function hmacHex(secret: string, value: string): Promise<string> {
	const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
	return toHex(await crypto.subtle.sign('HMAC', key, enc.encode(value)));
}

/** `hash` — уже посчитанный SHA-256 (как `secret_hash` в БД) */
async function secretMatches(secret: string, hash: string): Promise<boolean> {
	return (await sha256Hex(secret)) === hash;
}

function isValidSecret(value: unknown): value is string {
	return typeof value === 'string' && value.length >= 16 && value.length <= 256;
}

function generateSecret(): string {
	const bytes = crypto.getRandomValues(new Uint8Array(32));
	return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function readJsonBody(
	request: Request,
	maxBytes = MAX_BODY_BYTES
): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; status: number; error: string }> {
	const contentType = request.headers.get('content-type') ?? '';
	if (!contentType.toLowerCase().includes('application/json')) {
		return { ok: false, status: 415, error: 'Expected application/json' };
	}

	const declared = request.headers.get('content-length');
	const declaredLen = declared === null ? 0 : Number(declared);
	if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
		return { ok: false, status: 413, error: 'Payload too large' };
	}

	let bytes: Uint8Array;
	if (!request.body) {
		bytes = new Uint8Array(0);
	} else {
		const reader = request.body.getReader();
		const chunks: Uint8Array[] = [];
		let total = 0;
		try {
			while (true) {
				const { done, value } = await reader.read();
				if (done) break;
				total += value.byteLength;
				if (total > maxBytes) {
					await reader.cancel().catch(() => {});
					return { ok: false, status: 413, error: 'Payload too large' };
				}
				chunks.push(value);
			}
		} finally {
			reader.releaseLock();
		}
		bytes = new Uint8Array(total);
		let offset = 0;
		for (const chunk of chunks) {
			bytes.set(chunk, offset);
			offset += chunk.byteLength;
		}
	}

	try {
		const parsed = JSON.parse(dec.decode(bytes));
		if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
			return { ok: false, status: 400, error: 'Expected JSON object' };
		}
		return { ok: true, data: parsed as Record<string, unknown> };
	} catch {
		return { ok: false, status: 400, error: 'Invalid JSON' };
	}
}

function parseTypesField(raw: unknown): { ok: true; encoded: string | null } | { ok: false } {
	if (raw === undefined || raw === null) return { ok: true, encoded: null };
	if (!Array.isArray(raw) || raw.length > 32) return { ok: false };
	const unique = new Set<number>();
	for (const item of raw) {
		if (typeof item !== 'number' || !Number.isInteger(item) || item < 1 || item > 1024) return { ok: false };
		unique.add(item);
	}
	return { ok: true, encoded: JSON.stringify([...unique].sort((a, b) => a - b)) };
}

function decodeTypes(raw: string | null): number[] | null {
	if (!raw) return null;
	try {
		const parsed = JSON.parse(raw);
		return Array.isArray(parsed) ? parsed : null;
	} catch {
		return null;
	}
}

/**
 * IP конечного клиента за доверенным зеркалом. Шлюз Yandex кладёт его в X-Real-Remote-Address:
 * перезаписывает заголовок клиента и дописывает настоящий адрес справа от X-Forwarded-For клиента
 * поэтому берём правое значение: подставной левый адрес на лимит не влияет.
 */
function extractMirrorClientIp(request: Request): string {
	return (request.headers.get('x-real-remote-address') ?? '').split(',').map((s) => s.trim()).filter(Boolean).pop() ?? 'unknown';
}

/** Префикс IPv6 из `groups` групп по 16 бит (`2001:db8:0:7::/64`); для IPv4 — null */
function ipv6Prefix(ip: string, groups: number): string | null {
	if (!ip.includes(':') || ip.includes('.')) return null;
	const [head, tail] = ip.toLowerCase().split('::');
	const h = head ? head.split(':') : [];
	const t = tail ? tail.split(':') : [];
	const all = tail === undefined ? h : [...h, ...Array<string>(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t];
	return `${all.slice(0, groups).map((g) => g.replace(/^0+(?=.)/, '')).join(':')}::/${groups * 16}`;
}

/** Ключи лимита: IPv4 — адрес целиком, IPv6 — /64 (столько адресов у одного хоста) и /48 (у одного абонента) */
async function rateLimitKeys(request: Request, env: RegistryEnv): Promise<LimitKeys> {
	const mirrorSecret = env.MIRROR_SECRET?.trim();
	const mirrorHeader = request.headers.get('x-mirror-secret');
	const viaMirror = Boolean(mirrorSecret && mirrorHeader && (await secretMatches(mirrorHeader, await sha256Hex(mirrorSecret))));
	const ip = viaMirror ? extractMirrorClientIp(request) : request.headers.get('cf-connecting-ip')?.trim() || 'unknown';
	const prefix = viaMirror ? 'm:' : '';
	const wide = ipv6Prefix(ip, 3);
	return { host: prefix + (ipv6Prefix(ip, 4) ?? ip), wide: wide && prefix + wide };
}

/** Любая запись в D1. Общий потолок проверяем последним: запрос, отбитый личным лимитом, его не тратит */
async function canWrite(env: RegistryEnv, keys: LimitKeys): Promise<boolean> {
	return (
		(await withinLimit(env.CLIENT_WRITE_LIMITER, keys.host)) &&
		(keys.wide === null || (await withinLimit(env.CLIENT_WRITE_WIDE_LIMITER, keys.wide))) &&
		(await withinLimit(env.WRITE_GLOBAL_LIMITER, 'all'))
	);
}

/** Прибавляет к счётчику, только пока он ниже лимита: отказ ничего не пишет и не возвращает строк */
const QUOTA_BUMP_SQL = `INSERT INTO create_quota (key, day, count) VALUES (?, ?, 1)
	ON CONFLICT(key) DO UPDATE SET count = count + 1 WHERE count < ?
	RETURNING count`;

/**
 * Суточный лимит новых записей. В D1 лежит HMAC (ключ — SENDER_SECRET) от суток и ключа лимита:
 * без секрета адрес по нему не подобрать, а сутки в ключе не дают связать дни между собой.
 */
async function withinDailyCreates(env: RegistryEnv, keys: LimitKeys, secret: string, now: number): Promise<boolean> {
	const day = Math.floor(now / DAY_MS);
	const bump = async (key: string, limit: number) =>
		env.DB.prepare(QUOTA_BUMP_SQL).bind(await hmacHex(secret, `${day}\n${key}`), day, limit);
	const statements = [await bump(keys.host, DAILY_CREATE_LIMIT)];
	if (keys.wide !== null) statements.push(await bump(keys.wide, DAILY_CREATE_WIDE_LIMIT));
	const results = await env.DB.batch(statements);
	return results.every((res) => res.results.length > 0);
}

async function withinLimit(limiter: RateLimiterBinding | undefined, key: string): Promise<boolean> {
	return !limiter || (await limiter.limit({ key })).success;
}

async function authorizeSender(request: Request, env: RegistryEnv): Promise<Response | null> {
	const expected = env.SENDER_SECRET?.trim();
	if (!expected) return jsonResponse({ error: 'Sender auth not configured' }, 503);
	const auth = request.headers.get('authorization');
	if (!auth?.startsWith('Bearer ')) return jsonResponse({ error: 'Unauthorized' }, 401);
	return (await secretMatches(auth.slice('Bearer '.length), await sha256Hex(expected))) ? null : jsonResponse({ error: 'Forbidden' }, 403);
}

/** Монотонный timestamp (O(1) по индексу updated): исключает потерю записей в /v1/changes при рассинхроне часов между ЦОД CF */
const MONOTONIC_TS_SQL = 'MAX(?, COALESCE((SELECT MAX(updated) FROM devices), 0) + 1)';
/**
 * Единая операция мягкого удаления: освобождает UNIQUE(token) за счёт пробела, запрещённого в TOKEN_RE.
 * Применяется только к активным записям: у удалённых токен уже `gone …`, поэтому `deleted` просто ставится.
 */
const SOFT_DELETE_SET_SQL = `SET token = 'gone ' || id, types = NULL, deleted = ?, updated = ${MONOTONIC_TS_SQL}`;

/** Оставляет не более MAX_DEVICES_PER_USER самых свежих активных устройств на userHash */
function enforceDeviceLimitStatement(db: RegistryDatabase, userHash: string, now: number): RegistryStatement {
	return db
		.prepare(
			`UPDATE devices
			 ${SOFT_DELETE_SET_SQL}
			 WHERE deleted IS NULL
			   AND user_hash = ?
			   AND id NOT IN (
			     SELECT id FROM devices
			     WHERE user_hash = ? AND deleted IS NULL
			     ORDER BY updated DESC, id DESC
			     LIMIT ?
			   )`
		)
		.bind(now, now, userHash, userHash, MAX_DEVICES_PER_USER);
}

/**
 * Ежедневное обслуживание реестра (Cron Trigger):
 * 1) мягко удаляет неактивные устройства старше 30 дней (защита слотов сокета от вечного мусора);
 * 2) физически удаляет мягко удалённые записи старше 14 дней;
 * 3) удаляет счётчики суточного лимита за прошедшие сутки.
 */
export async function maintainDevices(env: RegistryEnv): Promise<{ expired: number; purged: number }> {
	const now = (env.now ?? Date.now)();
	const [expireRes, purgeRes] = await env.DB.batch([
		env.DB
			.prepare(`UPDATE devices ${SOFT_DELETE_SET_SQL} WHERE deleted IS NULL AND updated < ?`)
			.bind(now, now, now - STALE_DEVICE_TTL_MS),
		env.DB
			.prepare('DELETE FROM devices WHERE deleted IS NOT NULL AND deleted < ?')
			.bind(now - PURGE_RETENTION_MS),
		env.DB.prepare('DELETE FROM create_quota WHERE day < ?').bind(Math.floor(now / DAY_MS))
	]);
	return {
		expired: expireRes.meta?.changes ?? 0,
		purged: purgeRes.meta?.changes ?? 0
	};
}

async function handleRegisterDevice(request: Request, env: RegistryEnv, limitKeys: LimitKeys): Promise<Response> {
	const body = await readJsonBody(request);
	if (!body.ok) return jsonResponse({ error: body.error }, body.status);

	const { userHash, token, platform, types, id, secret } = body.data;
	if (typeof userHash !== 'string' || !USER_HASH_RE.test(userHash)) return jsonResponse({ error: 'Invalid userHash' }, 400);
	if (typeof token !== 'string' || !TOKEN_RE.test(token)) return jsonResponse({ error: 'Invalid token' }, 400);
	if (typeof platform !== 'string' || !ALLOWED_PLATFORMS.has(platform)) return jsonResponse({ error: 'Invalid platform' }, 400);
	const parsedTypes = parseTypesField(types);
	if (!parsedTypes.ok) return jsonResponse({ error: 'Invalid types' }, 400);

	let normalizedId: string | null = null;
	if (id !== undefined && id !== null) {
		if (typeof id !== 'string' || !UUID_RE.test(id)) return jsonResponse({ error: 'Invalid device id' }, 400);
		normalizedId = id.toLowerCase();
	}

	const normalizedHash = userHash.toLowerCase();
	const now = (env.now ?? Date.now)();
	let deviceId: string;
	let deviceSecret: string;

	// Обновление существующего устройства при ротации токена или смене настроек (по id + secret)
	const existingById = normalizedId
		? await env.DB
				.prepare('SELECT id, secret_hash FROM devices WHERE id = ?')
				.bind(normalizedId)
				.first<{ id: string; secret_hash: string }>()
		: null;

	if (existingById) {
		if (!isValidSecret(secret) || !(await secretMatches(secret, existingById.secret_hash))) {
			return jsonResponse({ error: 'Forbidden' }, 403);
		}
		if (!(await canWrite(env, limitKeys))) return jsonResponse({ error: 'Too many requests' }, 429);
		// Атомарная транзакция D1: освобождаем возможный конфликт токена, обновляем запись и применяем лимит устройств
		const clearConflict = env.DB
			.prepare(`UPDATE devices ${SOFT_DELETE_SET_SQL} WHERE token = ? AND id != ?`)
			.bind(now, now, token, existingById.id);
		const updateSelf = env.DB
			.prepare(
				`UPDATE devices
				 SET user_hash = ?, token = ?, platform = ?, types = ?, updated = ${MONOTONIC_TS_SQL}, deleted = NULL
				 WHERE id = ?`
			)
			.bind(normalizedHash, token, platform, parsedTypes.encoded, now, existingById.id);
		const enforceLimit = enforceDeviceLimitStatement(env.DB, normalizedHash, now);
		await env.DB.batch([clearConflict, updateSelf, enforceLimit]);
		deviceId = existingById.id;
		deviceSecret = secret;
	} else {
		const quotaSecret = env.SENDER_SECRET?.trim();
		if (!quotaSecret) return jsonResponse({ error: 'Registry not configured' }, 503);
		if (!(await canWrite(env, limitKeys)) || !(await withinDailyCreates(env, limitKeys, quotaSecret, now))) {
			return jsonResponse({ error: 'Too many requests' }, 429);
		}
		deviceSecret = generateSecret();
		const secretHash = await sha256Hex(deviceSecret);
		const candidateId = crypto.randomUUID();
		// Атомарная транзакция D1: upsert по token + вытеснение сверх лимита
		const upsert = env.DB
			.prepare(
				`INSERT INTO devices (id, user_hash, token, platform, types, secret_hash, created, updated, deleted)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ${MONOTONIC_TS_SQL}, NULL)
				 ON CONFLICT(token) DO UPDATE SET
				   user_hash = excluded.user_hash,
				   platform = excluded.platform,
				   types = excluded.types,
				   secret_hash = excluded.secret_hash,
				   updated = excluded.updated,
				   deleted = NULL
				 RETURNING id`
			)
			.bind(candidateId, normalizedHash, token, platform, parsedTypes.encoded, secretHash, now, now);
		const enforceLimit = enforceDeviceLimitStatement(env.DB, normalizedHash, now);
		const [upsertRes] = await env.DB.batch<{ id: string }>([upsert, enforceLimit]);
		deviceId = upsertRes.results[0]?.id ?? candidateId;
	}

	return jsonResponse({ id: deviceId, secret: deviceSecret });
}

async function handleDeleteDevice(request: Request, env: RegistryEnv, limitKeys: LimitKeys, id: string): Promise<Response> {
	if (!UUID_RE.test(id)) return jsonResponse({ error: 'Invalid device id' }, 400);
	const normalizedId = id.toLowerCase();

	const body = await readJsonBody(request);
	if (!body.ok) return jsonResponse({ error: body.error }, body.status);

	const { secret } = body.data;
	if (!isValidSecret(secret)) return jsonResponse({ error: 'Invalid secret' }, 400);

	const row = await env.DB
		.prepare('SELECT id, secret_hash, deleted FROM devices WHERE id = ?')
		.bind(normalizedId)
		.first<{ id: string; secret_hash: string; deleted: number | null }>();

	if (!row) return jsonResponse({ error: 'Not found' }, 404);
	if (!(await secretMatches(secret, row.secret_hash))) return jsonResponse({ error: 'Forbidden' }, 403);

	if (row.deleted === null) {
		if (!(await canWrite(env, limitKeys))) return jsonResponse({ error: 'Too many requests' }, 429);
		const now = (env.now ?? Date.now)();
		await env.DB
			.prepare(`UPDATE devices ${SOFT_DELETE_SET_SQL} WHERE deleted IS NULL AND id = ?`)
			.bind(now, now, normalizedId)
			.run();
	}
	return jsonResponse({ ok: true });
}

async function handleGetChanges(request: Request, env: RegistryEnv, url: URL): Promise<Response> {
	const authError = await authorizeSender(request, env);
	if (authError) return authError;

	const sinceRaw = url.searchParams.get('since');
	const after = url.searchParams.get('after') ?? '';
	const modeRaw = url.searchParams.get('mode');
	if (modeRaw !== null && modeRaw !== 'snapshot' && modeRaw !== 'delta') {
		return jsonResponse({ error: 'Invalid mode' }, 400);
	}
	const mode = modeRaw === 'snapshot' ? 'snapshot' : 'delta';

	if (sinceRaw !== null && !UINT_RE.test(sinceRaw)) return jsonResponse({ error: 'Invalid since' }, 400);
	const since = sinceRaw === null ? 0 : Number(sinceRaw);
	if (!Number.isSafeInteger(since) || since < 0) return jsonResponse({ error: 'Invalid since' }, 400);
	if (after.length > 64) return jsonResponse({ error: 'Invalid after' }, 400);

	const whereDeleted = mode === 'snapshot' ? 'deleted IS NULL AND ' : '';
	// Row-value comparison использует B-tree SEARCH по idx_devices_updated(updated, id) вместо полного SCAN
	const pageStmt = env.DB
		.prepare(
			`SELECT id, user_hash, token, platform, types, updated, deleted
			 FROM devices
			 WHERE ${whereDeleted}(updated, id) > (?, ?)
			 ORDER BY updated ASC, id ASC
			 LIMIT ?`
		)
		.bind(since, after, CHANGES_PAGE_LIMIT + 1);

	let results: ChangeRow[];
	let watermark: number | undefined;
	if (mode === 'snapshot' && since === 0 && after === '') {
		const maxStmt = env.DB.prepare('SELECT COALESCE(MAX(updated), 0) AS maxUpdated FROM devices');
		const [maxRes, pageRes] = await env.DB.batch<ChangeBatchRow>([maxStmt, pageStmt]);
		watermark = Number(maxRes.results[0]?.maxUpdated ?? 0);
		results = pageRes.results;
	} else {
		results = (await pageStmt.all<ChangeRow>()).results;
	}

	const hasMore = results.length > CHANGES_PAGE_LIMIT;
	const page = hasMore ? results.slice(0, CHANGES_PAGE_LIMIT) : results;

	const items = page.map((row) =>
		row.deleted !== null
			? { id: row.id, userHash: row.user_hash, deleted: true as const }
			: {
					id: row.id,
					userHash: row.user_hash,
					token: row.token,
					platform: row.platform,
					types: decodeTypes(row.types),
					deleted: false as const
				}
	);

	const last = page[page.length - 1];
	const cursor = last ? { since: last.updated, after: last.id } : { since, after };

	return jsonResponse({ items, cursor, hasMore, ...(watermark !== undefined && { watermark }) });
}

async function handleGone(request: Request, env: RegistryEnv): Promise<Response> {
	const authError = await authorizeSender(request, env);
	if (authError) return authError;

	const body = await readJsonBody(request, MAX_GONE_BODY_BYTES);
	if (!body.ok) return jsonResponse({ error: body.error }, body.status);

	const { tokens } = body.data;
	if (!Array.isArray(tokens) || tokens.length === 0 || tokens.length > MAX_GONE_BATCH) {
		return jsonResponse({ error: 'Expected non-empty tokens array' }, 400);
	}

	const uniqueTokens = new Set<string>();
	for (const token of tokens) {
		if (typeof token !== 'string' || !TOKEN_RE.test(token)) return jsonResponse({ error: 'Invalid token in tokens' }, 400);
		uniqueTokens.add(token);
	}

	const deduped = [...uniqueTokens];
	const now = (env.now ?? Date.now)();
	const placeholders = deduped.map(() => '?').join(',');
	const res = await env.DB
		.prepare(`UPDATE devices ${SOFT_DELETE_SET_SQL} WHERE deleted IS NULL AND token IN (${placeholders})`)
		.bind(now, now, ...deduped)
		.run();
	return jsonResponse({ ok: true, removed: res.meta?.changes ?? 0 });
}

const DELETE_PATH_RE = /^\/v1\/devices\/([^/]+)\/delete$/;

async function route(request: Request, env: RegistryEnv, url: URL): Promise<Response> {
	const { pathname } = url;
	const deleteMatch = pathname.match(DELETE_PATH_RE);

	if (request.method === 'OPTIONS') {
		return new Response(null, { status: pathname === '/v1/devices' || deleteMatch ? 204 : 404 });
	}

	if (request.method === 'GET' && pathname === '/health') return jsonResponse({ ok: true });

	if (request.method === 'POST' && (pathname === '/v1/devices' || deleteMatch)) {
		const limitKeys = await rateLimitKeys(request, env);
		if (!(await withinLimit(env.PUBLIC_LIMITER, limitKeys.host))) return jsonResponse({ error: 'Too many requests' }, 429);
		return deleteMatch ? handleDeleteDevice(request, env, limitKeys, deleteMatch[1]) : handleRegisterDevice(request, env, limitKeys);
	}

	if (request.method === 'GET' && pathname === '/v1/changes') return handleGetChanges(request, env, url);
	if (request.method === 'POST' && pathname === '/v1/gone') return handleGone(request, env);

	return jsonResponse({ error: 'Not found' }, 404);
}

export async function handleRegistryRequest(request: Request, env: RegistryEnv): Promise<Response> {
	const url = new URL(request.url);
	let response: Response;
	try {
		response = await route(request, env, url);
	} catch (err) {
		console.error(
			JSON.stringify({
				event: 'registry_error',
				method: request.method,
				// id устройства в журнал не пишем
				path: url.pathname.replace(DELETE_PATH_RE, '/v1/devices/{id}/delete'),
				error: err instanceof Error ? err.name : 'unknown'
			})
		);
		response = jsonResponse({ error: 'Internal server error' }, 500);
	}
	// Маршруты отправителя вызываются только с VPS: CORS им не нужен
	if (url.pathname !== '/v1/changes' && url.pathname !== '/v1/gone') {
		for (const [name, value] of Object.entries(CORS_HEADERS)) response.headers.set(name, value);
	}
	return response;
}
