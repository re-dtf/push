import assert from 'node:assert/strict';
import type { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import {
	DAILY_CREATE_LIMIT,
	DAILY_CREATE_WIDE_LIMIT,
	handleRegistryRequest,
	maintainDevices,
	MAX_GONE_BATCH,
	PURGE_RETENTION_MS,
	STALE_DEVICE_TTL_MS,
	type RegistryEnv
} from './api.ts';
import { createSqliteD1 } from './test-db.ts';

const HASH_A = 'a'.repeat(64);
const HASH_B = 'b'.repeat(64);
const TOKEN_1 = 'fcm-token-android-device-0000001';
const TOKEN_2 = 'fcm-token-android-device-0000002';
const SENDER_SECRET = 'super-secret-sender-key-for-tests';

function makeEnv(startTime = 1_700_000_000_000): {
	env: RegistryEnv;
	rawDb: DatabaseSync;
	tick: (ms?: number) => void;
} {
	let clock = startTime;
	const db = createSqliteD1();
	return {
		env: {
			DB: db,
			SENDER_SECRET,
			now: () => clock
		},
		rawDb: db.rawDb,
		tick(ms = 10) {
			clock += ms;
		}
	};
}

function req(path: string, init: RequestInit = {}): Request {
	return new Request(`https://push.redtf.org${path}`, init);
}

function jsonPost(path: string, body: unknown, headers: Record<string, string> = {}): Request {
	return req(path, {
		method: 'POST',
		headers: { 'Content-Type': 'application/json', ...headers },
		body: JSON.stringify(body)
	});
}

describe('registry API', () => {
	it('health, 404 и CORS preflight работают (приватные маршруты не отдают CORS)', async () => {
		const { env } = makeEnv();
		const health = await handleRegistryRequest(req('/health'), env);
		assert.equal(health.status, 200);
		assert.equal(health.headers.get('access-control-allow-origin'), '*');
		assert.deepEqual(await health.json(), { ok: true });

		const preflight = await handleRegistryRequest(req('/v1/devices', { method: 'OPTIONS' }), env);
		assert.equal(preflight.status, 204);
		assert.equal(preflight.headers.get('access-control-allow-origin'), '*');

		const missing = await handleRegistryRequest(req('/unknown'), env);
		assert.equal(missing.status, 404);
		assert.equal(missing.headers.get('access-control-allow-origin'), '*');

		const wrongMethodPrivate = await handleRegistryRequest(req('/v1/changes', { method: 'POST' }), env);
		assert.equal(wrongMethodPrivate.status, 404);
		assert.equal(wrongMethodPrivate.headers.get('access-control-allow-origin'), null);
	});

	it('валидирует Content-Type, входные поля, id, mode, управляющие символы, пустой since и размер тела', async () => {
		const { env } = makeEnv();

		const badContentType = await handleRegistryRequest(
			req('/v1/devices', {
				method: 'POST',
				headers: { 'Content-Type': 'text/plain' },
				body: JSON.stringify({ userHash: HASH_A, token: TOKEN_1, platform: 'android' })
			}),
			env
		);
		assert.equal(badContentType.status, 415);

		const badHash = await handleRegistryRequest(
			jsonPost('/v1/devices', { userHash: 'not-hex', token: TOKEN_1, platform: 'android' }),
			env
		);
		assert.equal(badHash.status, 400);

		const badId = await handleRegistryRequest(
			jsonPost('/v1/devices', { id: 'not-a-uuid!', userHash: HASH_A, token: TOKEN_1, platform: 'android' }),
			env
		);
		assert.equal(badId.status, 400);

		const badToken = await handleRegistryRequest(
			jsonPost('/v1/devices', { userHash: HASH_A, token: 'short', platform: 'android' }),
			env
		);
		assert.equal(badToken.status, 400);

		const ctrlToken = await handleRegistryRequest(
			jsonPost('/v1/devices', { userHash: HASH_A, token: `${TOKEN_1}\x00abc`, platform: 'android' }),
			env
		);
		assert.equal(ctrlToken.status, 400);

		const badPlatform = await handleRegistryRequest(
			jsonPost('/v1/devices', { userHash: HASH_A, token: TOKEN_1, platform: 'ios' }),
			env
		);
		assert.equal(badPlatform.status, 400);

		const badTypes = await handleRegistryRequest(
			jsonPost('/v1/devices', { userHash: HASH_A, token: TOKEN_1, platform: 'android', types: ['x'] }),
			env
		);
		assert.equal(badTypes.status, 400);

		const huge = await handleRegistryRequest(
			req('/v1/devices', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ userHash: HASH_A, token: 'x'.repeat(5000), platform: 'android' })
			}),
			env
		);
		assert.equal(huge.status, 413);

		// Битый percent-encoding в :id должен давать 400, а не 500
		const badUri = await handleRegistryRequest(
			jsonPost('/v1/devices/%E0%A4%A/delete', { secret: 'some-valid-secret-string-1234' }),
			env
		);
		assert.equal(badUri.status, 400);

		const emptySince = await handleRegistryRequest(
			req('/v1/changes?since=', { headers: { Authorization: `Bearer ${SENDER_SECRET}` } }),
			env
		);
		assert.equal(emptySince.status, 400);

		const badMode = await handleRegistryRequest(
			req('/v1/changes?mode=snaphot', { headers: { Authorization: `Bearer ${SENDER_SECRET}` } }),
			env
		);
		assert.equal(badMode.status, 400);
	});

	it('регистрирует устройство, обновляет при ротации/конфликте токена (включая uppercase UUID) и идемпотентно удаляет по секрету', async () => {
		const { env, tick } = makeEnv();

		const regRes = await handleRegistryRequest(
			jsonPost('/v1/devices', { userHash: HASH_A.toUpperCase(), token: TOKEN_1, platform: 'android', types: [16, 4, 16] }),
			env
		);
		assert.equal(regRes.status, 200);
		const reg = (await regRes.json()) as { id: string; secret: string };
		assert.ok(reg.id);
		assert.ok(reg.secret.length >= 32);

		// Второе устройство занимает TOKEN_2, затем первое атомарно забирает TOKEN_2 при ротации (передаём id в UPPERCASE)
		tick();
		const other = (await (
			await handleRegistryRequest(
				jsonPost('/v1/devices', { userHash: HASH_A, token: TOKEN_2, platform: 'android' }),
				env
			)
		).json()) as { id: string; secret: string };

		tick();
		const rotRes = await handleRegistryRequest(
			jsonPost('/v1/devices', {
				id: reg.id.toUpperCase(),
				secret: reg.secret,
				userHash: HASH_B,
				token: TOKEN_2,
				platform: 'android'
			}),
			env
		);
		assert.equal(rotRes.status, 200);
		const rot = (await rotRes.json()) as { id: string; secret: string };
		assert.equal(rot.id, reg.id);
		assert.equal(rot.secret, reg.secret);

		// Чужой секрет не может обновить или удалить запись
		const wrongUpdate = await handleRegistryRequest(
			jsonPost('/v1/devices', { id: reg.id, secret: 'wrong-secret-value-123456', userHash: HASH_A, token: TOKEN_2, platform: 'android' }),
			env
		);
		assert.equal(wrongUpdate.status, 403);

		const wrongDelete = await handleRegistryRequest(
			jsonPost(`/v1/devices/${reg.id}/delete`, { secret: 'wrong-secret-value-123456' }),
			env
		);
		assert.equal(wrongDelete.status, 403);

		// Свой секрет удаляет мягко даже при uppercase UUID в пути (и повторный запрос идемпотентен)
		tick();
		const delRes = await handleRegistryRequest(
			jsonPost(`/v1/devices/${reg.id.toUpperCase()}/delete`, { secret: reg.secret }),
			env
		);
		assert.equal(delRes.status, 200);

		const delAgain = await handleRegistryRequest(
			jsonPost(`/v1/devices/${reg.id}/delete`, { secret: reg.secret }),
			env
		);
		assert.equal(delAgain.status, 200);

		const changesRes = await handleRegistryRequest(
			req('/v1/changes?since=0', { headers: { Authorization: `Bearer ${SENDER_SECRET}` } }),
			env
		);
		assert.equal(changesRes.status, 200);
		const changes = (await changesRes.json()) as { items: Array<{ id: string; deleted: boolean; userHash: string }> };
		assert.equal(changes.items.length, 2);
		assert.ok(changes.items.some((i) => i.id === other.id && i.deleted));
		assert.ok(changes.items.some((i) => i.id === reg.id && i.deleted && i.userHash === HASH_B));
	});

	it('вытесняет старейшее устройство в одной транзакции при превышении лимита 10 на userHash', async () => {
		const { env, tick } = makeEnv();
		const ids: string[] = [];

		for (let i = 0; i < 11; i++) {
			tick();
			const res = await handleRegistryRequest(
				jsonPost('/v1/devices', {
					userHash: HASH_A,
					token: `fcm-token-android-device-limit-${String(i).padStart(3, '0')}`,
					platform: 'android'
				}),
				env
			);
			assert.equal(res.status, 200);
			ids.push(((await res.json()) as { id: string }).id);
		}

		const snapRes = await handleRegistryRequest(
			req('/v1/changes?mode=snapshot', { headers: { Authorization: `Bearer ${SENDER_SECRET}` } }),
			env
		);
		const snap = (await snapRes.json()) as { items: Array<{ id: string }>; watermark: number };
		assert.equal(snap.items.length, 10);
		assert.ok(typeof snap.watermark === 'number' && snap.watermark > 0);
		assert.ok(!snap.items.some((item) => item.id === ids[0]));
		assert.ok(snap.items.some((item) => item.id === ids[10]));
	});

	it('защищает /v1/changes и /v1/gone, принимает пачку из 50 реальных FCM-токенов (~8.5 КБ) и не удаляет проротированный токен', async () => {
		const { env, tick } = makeEnv();

		const noAuth = await handleRegistryRequest(req('/v1/changes'), env);
		assert.equal(noAuth.status, 401);

		const badAuth = await handleRegistryRequest(
			req('/v1/changes', { headers: { Authorization: 'Bearer nope' } }),
			env
		);
		assert.equal(badAuth.status, 403);

		const reg = (await (
			await handleRegistryRequest(
				jsonPost('/v1/devices', { userHash: HASH_A, token: TOKEN_1, platform: 'android' }),
				env
			)
		).json()) as { id: string; secret: string };

		// Устройство успело проротировать токен TOKEN_1 -> реальный 165-байтный FCM-токен
		const realisticToken = `${'f'.repeat(22)}:APA91b${'A'.repeat(136)}`;
		tick();
		await handleRegistryRequest(
			jsonPost('/v1/devices', { id: reg.id, secret: reg.secret, userHash: HASH_A, token: realisticToken, platform: 'android' }),
			env
		);

		// Запоздалый /v1/gone со старым TOKEN_1 не должен удалить живую запись
		tick();
		const staleGone = await handleRegistryRequest(
			jsonPost('/v1/gone', { tokens: [TOKEN_1] }, { Authorization: `Bearer ${SENDER_SECRET}` }),
			env
		);
		assert.equal(staleGone.status, 200);
		assert.deepEqual(await staleGone.json(), { ok: true, removed: 0 });

		// Максимальная пачка MAX_GONE_BATCH из реальных ~170-символьных токенов (> 8 КБ) проходит и лимит тела, и лимит 100 bind-параметров D1
		const maxBatch = [
			realisticToken,
			...Array.from({ length: MAX_GONE_BATCH - 1 }, (_, i) => `fcm${String(i).padStart(4, '0')}:APA91b${'x'.repeat(155)}`)
		];
		assert.ok(JSON.stringify({ tokens: maxBatch }).length > 8000);
		tick();
		const goneRes = await handleRegistryRequest(
			jsonPost('/v1/gone', { tokens: maxBatch }, { Authorization: `Bearer ${SENDER_SECRET}` }),
			env
		);
		assert.equal(goneRes.status, 200);
		assert.deepEqual(await goneRes.json(), { ok: true, removed: 1 });

		// Пачка сверх MAX_GONE_BATCH отклоняется с 400
		const tooBig = await handleRegistryRequest(
			jsonPost('/v1/gone', { tokens: [...maxBatch, 'fcm-token-extra-overflow-0001'] }, { Authorization: `Bearer ${SENDER_SECRET}` }),
			env
		);
		assert.equal(tooBig.status, 400);
	});

	it('rate limiter учитывает X-Mirror-Secret и устойчив к подставным адресам клиента', async () => {
		const { env } = makeEnv();
		env.MIRROR_SECRET = 'mirror-shared-secret';
		const seenKeys: string[] = [];
		env.PUBLIC_LIMITER = {
			async limit({ key }) {
				seenKeys.push(key);
				return { success: seenKeys.length < 4 };
			}
		};

		// Без MIRROR_SECRET заголовки адреса игнорируются (берётся cf-connecting-ip)
		const r1 = await handleRegistryRequest(
			jsonPost(
				'/v1/devices',
				{ userHash: HASH_A, token: TOKEN_1, platform: 'android' },
				{ 'CF-Connecting-IP': '1.2.3.4', 'X-Real-Remote-Address': '9.9.9.9' }
			),
			env
		);
		assert.equal(r1.status, 200);

		// С валидным MIRROR_SECRET берётся адрес, который шлюз положил в X-Real-Remote-Address
		const r2 = await handleRegistryRequest(
			jsonPost(
				'/v1/devices',
				{ userHash: HASH_A, token: TOKEN_2, platform: 'android' },
				{ 'CF-Connecting-IP': '5.5.5.5', 'X-Real-Remote-Address': '8.8.8.8', 'X-Mirror-Secret': 'mirror-shared-secret' }
			),
			env
		);
		assert.equal(r2.status, 200);

		// Подставной X-Forwarded-For клиента шлюз ставит левее настоящего адреса: берётся 8.8.8.8
		const r3 = await handleRegistryRequest(
			jsonPost(
				'/v1/devices',
				{ userHash: HASH_A, token: TOKEN_2, platform: 'android' },
				{ 'CF-Connecting-IP': '5.5.5.5', 'X-Real-Remote-Address': '1.1.1.1, 10.0.0.3,8.8.8.8', 'X-Mirror-Secret': 'mirror-shared-secret' }
			),
			env
		);
		assert.equal(r3.status, 200);

		// На четвёртый вызов лимитер возвращает 429 с CORS
		const r4 = await handleRegistryRequest(
			jsonPost('/v1/devices', { userHash: HASH_A, token: TOKEN_1, platform: 'android' }, { 'CF-Connecting-IP': '1.2.3.4' }),
			env
		);
		assert.equal(r4.status, 429);
		assert.equal(r4.headers.get('access-control-allow-origin'), '*');
		assert.deepEqual(seenKeys, ['1.2.3.4', 'm:8.8.8.8', 'm:8.8.8.8', '1.2.3.4']);
	});

	it('считает IPv6 по префиксам /64 и /48 и тратит личный лимит и общий потолок на каждую запись', async () => {
		const { env } = makeEnv();
		const publicKeys: string[] = [];
		const clientKeys: string[] = [];
		const wideKeys: string[] = [];
		const globalKeys: string[] = [];
		env.PUBLIC_LIMITER = { async limit({ key }) { publicKeys.push(key); return { success: true }; } };
		env.CLIENT_WRITE_LIMITER = { async limit({ key }) { clientKeys.push(key); return { success: clientKeys.length < 3 }; } };
		env.CLIENT_WRITE_WIDE_LIMITER = { async limit({ key }) { wideKeys.push(key); return { success: true }; } };
		env.WRITE_GLOBAL_LIMITER = { async limit({ key }) { globalKeys.push(key); return { success: true }; } };

		const register = (ip: string, body: Record<string, unknown>) =>
			handleRegistryRequest(jsonPost('/v1/devices', { userHash: HASH_A, platform: 'android', ...body }, { 'CF-Connecting-IP': ip }), env);

		const created = await register('2001:DB8:0:7::1', { token: TOKEN_1 });
		assert.equal(created.status, 200);
		const { id, secret } = (await created.json()) as { id: string; secret: string };

		// Обновление по id + secret тоже тратит личный лимит: иначе один адрес со своим устройством выбрал бы общий потолок
		assert.equal((await register('2001:db8:0:7:ffff::2', { token: TOKEN_2, id, secret })).status, 200);
		const limited = await register('203.0.113.9', { token: 'fcm-token-android-device-0000003' });
		assert.equal(limited.status, 429);
		assert.equal(limited.headers.get('access-control-allow-origin'), '*');

		assert.deepEqual(publicKeys, ['2001:db8:0:7::/64', '2001:db8:0:7::/64', '203.0.113.9']);
		assert.deepEqual(clientKeys, ['2001:db8:0:7::/64', '2001:db8:0:7::/64', '203.0.113.9']);
		// /48 считается только для IPv6; общий потолок — после личных лимитов, поэтому отбитый запрос его не тратит
		assert.deepEqual(wideKeys, ['2001:db8:0::/48', '2001:db8:0::/48']);
		assert.deepEqual(globalKeys, ['all', 'all']);

		// Личный лимит отказывает и в удалении
		const delLimited = await handleRegistryRequest(jsonPost(`/v1/devices/${id}/delete`, { secret }, { 'CF-Connecting-IP': '203.0.113.9' }), env);
		assert.equal(delLimited.status, 429);

		// Общий потолок отказывает в создании, обновлении и удалении, даже если адрес новый
		env.CLIENT_WRITE_LIMITER = undefined;
		env.WRITE_GLOBAL_LIMITER = { async limit() { return { success: false }; } };
		assert.equal((await register('198.51.100.7', { token: 'fcm-token-android-device-0000004' })).status, 429);
		assert.equal((await register('198.51.100.7', { token: TOKEN_1, id, secret })).status, 429);
		const del = await handleRegistryRequest(jsonPost(`/v1/devices/${id}/delete`, { secret }, { 'CF-Connecting-IP': '198.51.100.7' }), env);
		assert.equal(del.status, 429);
	});

	it('ограничивает новые записи за сутки по IP, /64 и /48, не считает обновления и не хранит адреса', async () => {
		const { env, rawDb, tick } = makeEnv();
		let n = 0;
		const create = (ip: string) => {
			n++;
			return handleRegistryRequest(
				jsonPost(
					'/v1/devices',
					{ userHash: n.toString(16).padStart(64, '0'), token: `fcm-token-android-quota-${String(n).padStart(8, '0')}`, platform: 'android' },
					{ 'CF-Connecting-IP': ip }
				),
				env
			);
		};

		let first: { id: string; secret: string } | undefined;
		for (let i = 0; i < DAILY_CREATE_LIMIT; i++) {
			const res = await create('203.0.113.9');
			assert.equal(res.status, 200);
			first ??= (await res.json()) as { id: string; secret: string };
		}
		const over = await create('203.0.113.9');
		assert.equal(over.status, 429);
		assert.equal(over.headers.get('access-control-allow-origin'), '*');
		// Отказ ничего не пишет: счётчик остался на лимите
		assert.equal((rawDb.prepare('SELECT MAX(count) AS c FROM create_quota').get() as { c: number }).c, DAILY_CREATE_LIMIT);

		// Обновление своей записи по id + secret суточный лимит не тратит, другой адрес считается отдельно
		const update = await handleRegistryRequest(
			jsonPost('/v1/devices', { userHash: HASH_A, token: TOKEN_1, platform: 'android', ...first }, { 'CF-Connecting-IP': '203.0.113.9' }),
			env
		);
		assert.equal(update.status, 200);
		assert.equal((await create('198.51.100.7')).status, 200);

		// IPv6: каждая /64 упирается в свой лимит, а вся /48 — в общий
		let created = 0;
		for (let net = 0; created < DAILY_CREATE_WIDE_LIMIT; net++) {
			for (let i = 0; i < DAILY_CREATE_LIMIT && created < DAILY_CREATE_WIDE_LIMIT; i++, created++) {
				assert.equal((await create(`2001:db8:0:${net}::${i + 1}`)).status, 200);
			}
		}
		assert.equal((await create('2001:db8:0:ff::1')).status, 429);

		// В D1 только HMAC: адресов и префиксов нет
		const keys = rawDb.prepare('SELECT key FROM create_quota').all() as Array<{ key: string }>;
		assert.ok(keys.every(({ key }) => /^[0-9a-f]{64}$/.test(key)));

		// Через сутки лимит снова свободен, а cron удаляет вчерашние счётчики
		tick(24 * 60 * 60 * 1000);
		assert.equal((await create('203.0.113.9')).status, 200);
		await maintainDevices(env);
		assert.equal((rawDb.prepare('SELECT COUNT(*) AS c FROM create_quota').get() as { c: number }).c, 1);
	});

	it('использует индексный SEARCH без TEMP B-TREE, не теряет записи при clock skew, обслуживает TTL/purge и ловит 500 с CORS', async () => {
		let clock = 1_700_000_005_000;
		const db = createSqliteD1();
		const env: RegistryEnv = {
			DB: db,
			SENDER_SECRET,
			now: () => clock
		};

		// Проверяем, что запросы используют индексы (SEARCH), а лимит устройств не требует TEMP B-TREE
		const changesPlan = db.rawDb
			.prepare(
				'EXPLAIN QUERY PLAN SELECT id, user_hash, token, platform, types, updated, deleted FROM devices WHERE (updated, id) > (?, ?) ORDER BY updated ASC, id ASC LIMIT ?'
			)
			.all(0, '', 501) as Array<{ detail: string }>;
		assert.ok(changesPlan.some((row) => /SEARCH devices USING (?:COVERING )?INDEX idx_devices_updated/.test(row.detail)));

		const limitSubqueryPlan = db.rawDb
			.prepare(
				'EXPLAIN QUERY PLAN SELECT id FROM devices WHERE user_hash = ? AND deleted IS NULL ORDER BY updated DESC, id DESC LIMIT ?'
			)
			.all(HASH_A, 10) as Array<{ detail: string }>;
		assert.ok(
			limitSubqueryPlan.some((row) => /SEARCH devices USING (?:COVERING )?INDEX idx_devices_active_user/.test(row.detail))
		);
		assert.ok(!limitSubqueryPlan.some((row) => /TEMP B-TREE/.test(row.detail)));

		const purgePlan = db.rawDb
			.prepare('EXPLAIN QUERY PLAN DELETE FROM devices WHERE deleted IS NOT NULL AND deleted < ?')
			.all(clock) as Array<{ detail: string }>;
		assert.ok(purgePlan.some((row) => /SEARCH devices USING (?:COVERING )?INDEX idx_devices_deleted/.test(row.detail)));

		const reg = (await (
			await handleRegistryRequest(jsonPost('/v1/devices', { userHash: HASH_A, token: TOKEN_1, platform: 'android' }), env)
		).json()) as { id: string; secret: string };

		const first = (await (
			await handleRegistryRequest(req('/v1/changes?since=0', { headers: { Authorization: `Bearer ${SENDER_SECRET}` } }), env)
		).json()) as { cursor: { since: number; after: string } };

		// Другой ЦОД отстаёт на 2 секунды, но updated монотонно растёт и запись попадает в дельту
		clock -= 2000;
		await handleRegistryRequest(jsonPost('/v1/devices', { userHash: HASH_B, token: TOKEN_2, platform: 'android' }), env);

		const delta = (await (
			await handleRegistryRequest(
				req(`/v1/changes?since=${first.cursor.since}&after=${encodeURIComponent(first.cursor.after)}`, {
					headers: { Authorization: `Bearer ${SENDER_SECRET}` }
				}),
				env
			)
		).json()) as { items: Array<{ token: string }> };
		assert.equal(delta.items.length, 1);
		assert.equal(delta.items[0].token, TOKEN_2);

		const overflow = await handleRegistryRequest(
			req('/v1/changes?since=1e100', { headers: { Authorization: `Bearer ${SENDER_SECRET}` } }),
			env
		);
		assert.equal(overflow.status, 400);

		// Мягко удаляем первую запись; вторую оставляем неактивной на >30 дней
		await handleRegistryRequest(jsonPost(`/v1/devices/${reg.id}/delete`, { secret: reg.secret }), env);
		assert.deepEqual(await maintainDevices(env), { expired: 0, purged: 0 });

		// Через 15 дней первая удалённая физически чистится, вторая жива
		clock += PURGE_RETENTION_MS + 24 * 60 * 60 * 1000;
		assert.deepEqual(await maintainDevices(env), { expired: 0, purged: 1 });

		// Через ещё 16 дней (>30 дней без обновления) вторая мягко протухает, а через 14 дней чистится физически
		clock += STALE_DEVICE_TTL_MS - PURGE_RETENTION_MS;
		assert.deepEqual(await maintainDevices(env), { expired: 1, purged: 0 });

		clock += PURGE_RETENTION_MS + 1000;
		assert.deepEqual(await maintainDevices(env), { expired: 0, purged: 1 });

		// Ошибка БД на публичном эндпоинте возвращает JSON 500 с CORS-заголовком
		const brokenEnv: RegistryEnv = {
			SENDER_SECRET,
			DB: {
				prepare() {
					throw new Error('DB unavailable');
				},
				async batch() {
					throw new Error('DB unavailable');
				}
			}
		};
		const errRes = await handleRegistryRequest(
			jsonPost('/v1/devices', { userHash: HASH_A, token: TOKEN_1, platform: 'android' }),
			brokenEnv
		);
		assert.equal(errRes.status, 500);
		assert.equal(errRes.headers.get('access-control-allow-origin'), '*');

		// В журнал ошибки не попадает id устройства из пути
		const logged: string[] = [];
		const origError = console.error;
		console.error = (line: string) => logged.push(line);
		try {
			await handleRegistryRequest(jsonPost(`/v1/devices/${reg.id}/delete`, { secret: reg.secret }), brokenEnv);
		} finally {
			console.error = origError;
		}
		assert.equal(logged.length, 1);
		assert.ok(logged[0].includes('/v1/devices/{id}/delete'));
		assert.ok(!logged[0].includes(reg.id));
	});
});
