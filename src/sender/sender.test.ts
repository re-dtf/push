import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { handleRegistryRequest, MAX_GONE_BATCH, type RegistryEnv } from '../registry/api.ts';
import { createSqliteD1 } from '../registry/test-db.ts';
import { DtfSocketPool, type WebSocketLike } from './dtf-socket.ts';
import { createSignedJwt, FcmClient, parseServiceAccount } from './fcm.ts';
import { BurstCoalescer, buildFcmPayload, buildNotificationUrl, parseDtfNotification } from './format.ts';
import { createConcurrencyLimiter, createSender, DeviceStore, GONE_BATCH_SIZE, loadConfig, type SenderDeps } from './index.ts';

class FakeWebSocket implements WebSocketLike {
	readyState = 1;
	sent: string[] = [];
	closed = false;
	failSend = false;
	onmessage: ((ev: { data: unknown }) => void) | null = null;
	onerror: ((ev: unknown) => void) | null = null;
	onclose: ((ev: unknown) => void) | null = null;

	send(data: string): void {
		if (this.failSend) throw new Error('broken pipe');
		this.sent.push(data);
	}

	close(): void {
		this.closed = true;
		this.readyState = 3;
	}

	receive(data: string): void {
		this.onmessage?.({ data });
	}
}

describe('format & coalescer', () => {
	it('разбирает уведомление DTF, режет unsafe int, строит путь и не рвёт суррогатные пары эмодзи', () => {
		const ev = parseDtfNotification({
			type: 16,
			text: '  Вася   ответил на комментарий  ',
			data: { entryId: 5174801, commentId: 70242806 }
		});
		assert.deepEqual(ev, {
			type: 16,
			text: 'Вася ответил на комментарий',
			entryId: 5174801,
			commentId: 70242806
		});
		assert.equal(buildNotificationUrl(ev!), '/post/5174801?comment=70242806');

		const postOnly = parseDtfNotification({ type: 2, text: 'Реакция на пост', data: { entryId: 100 } });
		assert.equal(buildNotificationUrl(postOnly!), '/post/100');

		// Строка из 25 цифр превышает MAX_SAFE_INTEGER и отбрасывается
		const unsafeId = parseDtfNotification({ type: 2, text: 'Пост', data: { entryId: '9'.repeat(25) } });
		assert.equal(unsafeId?.entryId, undefined);
		assert.equal(buildNotificationUrl(unsafeId!), '/notifications');

		const unknown = parseDtfNotification({ type: 64, text: '', textParts: { title: '  Новый   пост  ' } });
		assert.equal(unknown?.text, 'Новый пост');
		assert.equal(buildNotificationUrl(unknown!), '/notifications');

		const longEmoji = parseDtfNotification({ type: 16, text: '🔥'.repeat(350) });
		assert.ok(longEmoji);
		assert.equal([...longEmoji.text].length, 300);
		assert.ok(longEmoji.text.endsWith('…'));
		// encodeURIComponent бросает URIError, если обрезка оставила одинокий суррогат
		assert.doesNotThrow(() => encodeURIComponent(longEmoji.text));

		assert.equal(parseDtfNotification({ type: 'bad' }), null);
		// Служебное событие без текста (например, только счётчик) пуш не порождает
		assert.equal(parseDtfNotification({ type: 16, counter: 0 }), null);
		assert.equal(parseDtfNotification({ type: 16, text: '   ', textParts: { title: ' ' } }), null);
	});

	it('выбирает канал по виду уведомления, а тег — по id, виду и сущности', () => {
		const payload = (type: number, data?: Record<string, number>) =>
			buildFcmPayload([parseDtfNotification({ type, text: 'x', data })!])!;

		assert.deepEqual(
			[2, 4, 8, 16, 32, 64, 999].map((type) => payload(type).channelId),
			[
				'dtf_reactions',
				'dtf_reactions',
				'dtf_notifications',
				'dtf_replies',
				'dtf_replies',
				'dtf_subscriptions',
				'dtf_notifications'
			]
		);

		assert.equal(payload(16, { id: 3, entryId: 10, commentId: 1 }).tag, 'n:3:16:1');
		// Тот же id у другого комментария первый не затирает
		assert.equal(payload(16, { id: 3, entryId: 10, commentId: 2 }).tag, 'n:3:16:2');
		assert.equal(payload(2, { entryId: 10 }).tag, 'n:0:2:10');
		assert.equal(payload(64, { id: 7 }).tag, 'n:7:64:0');
		assert.equal(payload(64).tag, undefined);
	});

	it('склеивает пачку событий и различает одинаковую цель от событий без entryId', () => {
		const a = parseDtfNotification({ type: 16, text: 'Ответ 1', data: { entryId: 10, commentId: 1 } })!;
		const b = parseDtfNotification({ type: 16, text: 'Ответ 2', data: { entryId: 10, commentId: 1 } })!;
		const c = parseDtfNotification({ type: 4, text: 'Реакция', data: { entryId: 20, commentId: 2 } })!;
		const d1 = parseDtfNotification({ type: 64, text: 'Подписчик 1' })!;
		const d2 = parseDtfNotification({ type: 64, text: 'Подписчик 2' })!;

		const reply = { title: 'DTF', channelId: 'dtf_replies', tag: 'n:0:16:1' };

		assert.deepEqual(buildFcmPayload([a]), { ...reply, body: 'Ответ 1', url: '/post/10?comment=1' });

		assert.deepEqual(buildFcmPayload([a, b]), { ...reply, body: 'Ответ 2 (+1)', url: '/post/10?comment=1' });

		// Реакция следом за ответом не уводит пачку в канал реакций: заглавным остаётся ответ
		assert.deepEqual(buildFcmPayload([a, c]), { ...reply, body: 'Ответ 1 (и ещё 1)', url: '/notifications' });

		assert.deepEqual(buildFcmPayload([d1, d2]), {
			title: 'DTF',
			channelId: 'dtf_subscriptions',
			body: 'Подписчик 2 (и ещё 1)',
			url: '/notifications'
		});
	});

	it('BurstCoalescer буферизует всплеск, отдаёт одной пачкой и сбрасывает буфер через flushAll', async () => {
		const batches: Array<{ hash: string; count: number }> = [];
		const coalescer = new BurstCoalescer(25, (hash, events) => {
			batches.push({ hash, count: events.length });
		});

		const ev = parseDtfNotification({ type: 16, text: 'Ответ' })!;
		coalescer.push('hash1', ev);
		coalescer.push('hash1', ev);
		coalescer.push('hash2', ev);

		assert.equal(batches.length, 0);
		await new Promise((r) => setTimeout(r, 60));
		assert.deepEqual(batches, [
			{ hash: 'hash1', count: 2 },
			{ hash: 'hash2', count: 1 }
		]);

		coalescer.push('hash3', ev);
		coalescer.flushAll();
		assert.equal(batches.length, 3);
		assert.deepEqual(batches[2], { hash: 'hash3', count: 1 });
		coalescer.clear();
	});
});

describe('FcmClient & config', () => {
	const { privateKey } = generateKeyPairSync('rsa', {
		modulusLength: 2048,
		privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
		publicKeyEncoding: { type: 'spki', format: 'pem' }
	});
	const account = {
		project_id: 'redtf-test-project',
		client_email: 'sender@redtf-test-project.iam.gserviceaccount.com',
		private_key: privateKey
	};

	it('валидирует private_key, REGISTRY_URL (https / localhost / без query и credentials) и числовые переменные окружения на старте', () => {
		assert.ok(GONE_BATCH_SIZE <= MAX_GONE_BATCH);
		const saPath = join(mkdtempSync(join(tmpdir(), 'redtf-push-')), 'firebase-sa.json');
		writeFileSync(saPath, JSON.stringify(account));
		assert.throws(() => loadConfig({ REGISTRY_URL: 'https://push.redtf.org', SENDER_SECRET: 's' }), /Missing GOOGLE_APPLICATION_CREDENTIALS/);
		assert.throws(
			() => parseServiceAccount(JSON.stringify({ ...account, private_key: 'not-a-valid-pem' })),
			/malformed private_key/
		);
		assert.throws(
			() => loadConfig({ REGISTRY_URL: 'not-a-url', SENDER_SECRET: 's', GOOGLE_APPLICATION_CREDENTIALS: saPath }),
			/Invalid REGISTRY_URL/
		);
		assert.throws(
			() => loadConfig({ REGISTRY_URL: 'http://push.redtf.org', SENDER_SECRET: 's', GOOGLE_APPLICATION_CREDENTIALS: saPath }),
			/must use https/
		);
		assert.throws(
			() =>
				loadConfig({
					REGISTRY_URL: 'https://push.redtf.org?foo=bar',
					SENDER_SECRET: 's',
					GOOGLE_APPLICATION_CREDENTIALS: saPath
				}),
			/Invalid REGISTRY_URL/
		);
		assert.throws(
			() =>
				loadConfig({
					REGISTRY_URL: 'https://user:pass@push.redtf.org',
					SENDER_SECRET: 's',
					GOOGLE_APPLICATION_CREDENTIALS: saPath
				}),
			/Invalid REGISTRY_URL/
		);
		assert.doesNotThrow(() =>
			loadConfig({ REGISTRY_URL: 'http://127.0.0.1:8787', SENDER_SECRET: 's', GOOGLE_APPLICATION_CREDENTIALS: saPath })
		);
		assert.throws(
			() =>
				loadConfig({
					REGISTRY_URL: 'https://push.redtf.org',
					SENDER_SECRET: 's',
					GOOGLE_APPLICATION_CREDENTIALS: saPath,
					POLL_INTERVAL_MS: '30s'
				}),
			/Invalid POLL_INTERVAL_MS/
		);

		// Под systemd секреты читаются из LoadCredential=, а переменные окружения с ними не нужны
		const credentials = mkdtempSync(join(tmpdir(), 'redtf-push-cred-'));
		writeFileSync(join(credentials, 'sender-secret'), 'file-secret\n');
		writeFileSync(join(credentials, 'firebase-sa.json'), JSON.stringify(account));
		const fromCredentials = loadConfig({
			REGISTRY_URL: 'https://push.redtf.org',
			SENDER_SECRET: 'ignored',
			CREDENTIALS_DIRECTORY: credentials,
			STATE_DIRECTORY: '/var/lib/redtf-push'
		});
		assert.equal(fromCredentials.senderSecret, 'file-secret');
		assert.equal(parseServiceAccount(fromCredentials.serviceAccountJson).client_email, account.client_email);
		assert.equal(fromCredentials.stateDir, '/var/lib/redtf-push');
	});

	it('подписывает JWT RS256, не стирает токены на SENDER_ID_MISMATCH, корректно кэширует короткий expires_in и рефрешит 401', async () => {
		const jwt = createSignedJwt(account, 1_700_000_000);
		assert.equal(jwt.split('.').length, 3);

		let oauthCalls = 0;
		let oauthExpiresIn = 3600;
		let unauthorizedOnce = false;
		const fakeFetch: typeof fetch = async (input, init) => {
			assert.equal(init?.redirect, 'error');
			const url = String(input);
			if (url.includes('oauth2.googleapis.com')) {
				oauthCalls++;
				return new Response(JSON.stringify({ access_token: `tok-${oauthCalls}`, expires_in: oauthExpiresIn }), { status: 200 });
			}
			const authHeader = (init?.headers as Record<string, string>)?.Authorization;
			const body = JSON.parse(String(init?.body)) as {
				message: { token: string; data: { url: string }; android: { ttl: string } };
			};
			assert.equal(body.message.android.ttl, '86400s');

			if (body.message.token === 'dead-token') {
				return new Response(
					JSON.stringify({
						error: {
							code: 404,
							status: 'NOT_FOUND',
							details: [{ '@type': 'type.googleapis.com/google.firebase.fcm.v1.FcmError', errorCode: 'UNREGISTERED' }]
						}
					}),
					{ status: 404 }
				);
			}
			if (body.message.token === 'sender-mismatch') {
				return new Response(
					JSON.stringify({
						error: {
							code: 403,
							status: 'PERMISSION_DENIED',
							details: [{ '@type': 'type.googleapis.com/google.firebase.fcm.v1.FcmError', errorCode: 'SENDER_ID_MISMATCH' }]
						}
					}),
					{ status: 403 }
				);
			}
			if (body.message.token === 'wrong-project-404') {
				return new Response(JSON.stringify({ error: { code: 404, status: 'NOT_FOUND' } }), { status: 404 });
			}
			if (body.message.token === 'bad-arg-token') {
				return new Response(
					JSON.stringify({
						error: {
							code: 400,
							status: 'INVALID_ARGUMENT',
							message: 'The registration token is not a valid FCM registration token'
						}
					}),
					{ status: 400 }
				);
			}
			if (body.message.token === 'trigger-401' && authHeader === 'Bearer tok-1') {
				unauthorizedOnce = true;
				return new Response(JSON.stringify({ error: { code: 401, status: 'UNAUTHENTICATED' } }), { status: 401 });
			}
			assert.equal(body.message.data.url, '/post/42');
			// Без канала и тега этих полей в сообщении нет, видимость на экране блокировки задана всегда
			assert.deepEqual((body.message.android as { notification?: unknown }).notification, { visibility: 'PRIVATE' });
			return new Response(JSON.stringify({ name: 'projects/redtf-test-project/messages/1' }), { status: 200 });
		};

		let clock = 1_700_000_000_000;
		const client = new FcmClient(account, { fetchImpl: fakeFetch, now: () => clock });

		const r1 = await client.send('good-token', { title: 'DTF', body: 'Привет', url: '/post/42' });
		assert.deepEqual(r1, { ok: true, unregistered: false, status: 200 });

		const r2 = await client.send('dead-token', { title: 'DTF', body: 'Привет', url: '/post/42' });
		assert.equal(r2.unregistered, true);

		// SENDER_ID_MISMATCH и голый 404 не должны помечать токен мёртвым
		const rMismatch = await client.send('sender-mismatch', { title: 'DTF', body: 'Привет', url: '/post/42' });
		assert.equal(rMismatch.unregistered, false);
		assert.equal(rMismatch.errorCode, 'SENDER_ID_MISMATCH');

		const rWrongProj = await client.send('wrong-project-404', { title: 'DTF', body: 'Привет', url: '/post/42' });
		assert.equal(rWrongProj.unregistered, false);

		// INVALID_ARGUMENT про registration token помечает токен мёртвым
		const rBadArg = await client.send('bad-arg-token', { title: 'DTF', body: 'Привет', url: '/post/42' });
		assert.equal(rBadArg.unregistered, true);

		// Два параллельных запроса получили 401 на tok-1 -> ровно один refresh до tok-2
		const [u1, u2] = await Promise.all([
			client.send('trigger-401', { title: 'DTF', body: '1', url: '/post/42' }),
			client.send('trigger-401', { title: 'DTF', body: '2', url: '/post/42' })
		]);
		assert.equal(unauthorizedOnce, true);
		assert.equal(u1.ok, true);
		assert.equal(u2.ok, true);
		assert.equal(oauthCalls, 2);

		// Короткий expires_in (120 с) не должен кэшироваться на 55 минут
		oauthExpiresIn = 120;
		clock += 56 * 60 * 1000;
		await client.send('good-token', { title: 'DTF', body: 'Короткий TTL', url: '/post/42' });
		assert.equal(oauthCalls, 3);
		clock += 31_000;
		await client.send('good-token', { title: 'DTF', body: 'Обновился', url: '/post/42' });
		assert.equal(oauthCalls, 4);

		// Очень короткий expires_in (10 с < 30 с) не должен кэшироваться на 30 с
		oauthExpiresIn = 10;
		clock += 31_000;
		await client.send('good-token', { title: 'DTF', body: '10с TTL', url: '/post/42' });
		assert.equal(oauthCalls, 5);
		clock += 11_000;
		await client.send('good-token', { title: 'DTF', body: 'Истёк через 11с', url: '/post/42' });
		assert.equal(oauthCalls, 6);
	});

	it('отдаёт паузу повтора при 429/5xx с учётом Retry-After, сам не повторяет, а validate шлёт validate_only', async () => {
		const statuses: number[] = [];
		const bodies: Array<{ validate_only?: boolean }> = [];
		let replies: number[] = [];
		const fakeFetch: typeof fetch = async (input, init) => {
			if (String(input).includes('oauth2.googleapis.com')) {
				return new Response(JSON.stringify({ access_token: 'tok', expires_in: 3600 }), { status: 200 });
			}
			bodies.push(JSON.parse(String(init?.body)));
			const status = replies.shift() ?? 200;
			statuses.push(status);
			return new Response(status === 200 ? '{}' : JSON.stringify({ error: { status: 'UNAVAILABLE' } }), {
				status,
				headers: { 'Retry-After': '0' }
			});
		};
		const client = new FcmClient(account, { fetchImpl: fakeFetch });
		const payload = { title: 'DTF', body: 'Привет', url: '/post/42' };

		replies = [503];
		const unavailable = await client.send('good-token', payload);
		assert.equal(unavailable.status, 503);
		assert.equal(unavailable.retryAfterMs, 0);
		replies = [400];
		assert.equal((await client.send('good-token', payload)).retryAfterMs, undefined);
		assert.deepEqual(statuses, [503, 400]);
		assert.ok(bodies.every((b) => b.validate_only === undefined));

		assert.equal((await client.validate('good-token')).ok, true);
		assert.equal(bodies.at(-1)?.validate_only, true);
	});
});

describe('DtfSocketPool, DeviceStore & ConcurrencyLimiter', () => {
	it('подписывается на mobile:{userHash} без учёта регистра, игнорирует повторные 0/40, переживает исключение в onEvent и соблюдает лимит каналов', async () => {
		const sockets: FakeWebSocket[] = [];
		const received: Array<{ hash: string; type: unknown }> = [];
		const statuses: Array<{ status: string; detail?: string }> = [];
		let limitHits = 0;
		let throwOnEvent = false;

		const pool = new DtfSocketPool({
			maxChannelsPerSocket: 1,
			maxTotalChannels: 2,
			createWebSocket: () => {
				const ws = new FakeWebSocket();
				sockets.push(ws);
				return ws;
			},
			onEvent: (hash, data) => {
				if (throwOnEvent) throw new Error('handler boom');
				received.push({ hash, type: data.type });
			},
			onStatus: (status, detail) => statuses.push({ status, detail }),
			onLimitReached: () => limitHits++
		});

		const store = new DeviceStore({
			onHashAdded: (hash) => pool.subscribe(hash),
			onHashRemoved: (hash) => pool.unsubscribe(hash)
		});

		const h1 = 'a1'.repeat(32);
		const h2 = '2'.repeat(64);
		const h3 = '3'.repeat(64);
		store.apply({ id: 'd1', userHash: h1, token: 't1', platform: 'android', types: null, deleted: false });
		assert.equal(store.getDevices(h1).length, 1);
		store.apply({ id: 'd2', userHash: h2, token: 't2', platform: 'android', types: [16], deleted: false });
		// Третий канал превышает maxTotalChannels=2
		store.apply({ id: 'd3', userHash: h3, token: 't3', platform: 'android', types: null, deleted: false });

		assert.equal(sockets.length, 2);
		assert.equal(limitHits, 1);

		sockets[0].receive('0{"sid":"s1","pingInterval":25000,"pingTimeout":20000}');
		sockets[0].receive('40');
		const subCountAfterFirst40 = sockets[0].sent.filter((f) => f.includes('"subscribe"')).length;
		assert.equal(subCountAfterFirst40, 1);
		assert.ok(sockets[0].sent.includes(`42["subscribe",{"channel":"mobile:${h1}"}]`));

		// Повторный 40 и повторный 0 в состоянии ready игнорируются и не дублируют подписки
		sockets[0].receive('40');
		sockets[0].receive('0{"sid":"s2","pingInterval":25000,"pingTimeout":20000}');
		assert.equal(sockets[0].sent.filter((f) => f.includes('"subscribe"')).length, 1);
		assert.equal(pool.stats().readySockets, 1);

		sockets[0].receive('2');
		assert.ok(sockets[0].sent.includes('3'));

		// Входящее уведомление (даже если регистр хеша отличается)
		sockets[0].receive(`42["event",{"channel":"mobile:${h1.toUpperCase()}","data":{"type":16,"text":"Ответ"}}]`);
		assert.deepEqual(received, [{ hash: h1, type: 16 }]);

		// Исключение внутри onEvent не пробивает наружу
		throwOnEvent = true;
		assert.doesNotThrow(() =>
			sockets[0].receive(`42["event",{"channel":"mobile:${h1}","data":{"type":16,"text":"Бум"}}]`)
		);
		throwOnEvent = false;

		// Смена userHash на существующем устройстве отписывает старый и подписывает новый
		const h4 = '4'.repeat(64);
		store.apply({ id: 'd2', userHash: h4, token: 't2', platform: 'android', types: [16], deleted: false });
		assert.equal(store.getDevices(h2).length, 0);
		assert.equal(store.getDevices(h4).length, 1);

		// Ошибка ws.send() на активном сокете переводит его в disconnected (send_error)
		sockets[0].failSend = true;
		sockets[0].receive('2');
		assert.ok(statuses.some((s) => s.status === 'disconnected' && s.detail === 'send_error'));

		// Удаление последнего устройства на сокете закрывает его без лишнего unsubscribe
		const sentBeforeClose = sockets[0].sent.length;
		store.remove('d1');
		assert.equal(sockets[0].closed, true);
		assert.equal(sockets[0].sent.length, sentBeforeClose);
		assert.equal(pool.stats().sockets, 1);

		pool.close();
	});

	it('DtfSocket батчит подписки при >50 каналах', async () => {
		const sockets: FakeWebSocket[] = [];
		const pool = new DtfSocketPool({
			maxChannelsPerSocket: 100,
			maxTotalChannels: 100,
			createWebSocket: () => {
				const ws = new FakeWebSocket();
				sockets.push(ws);
				return ws;
			},
			onEvent: () => {}
		});

		for (let i = 0; i < 65; i++) {
			pool.subscribe(i.toString(16).padStart(64, '0'));
		}
		assert.equal(sockets.length, 1);
		sockets[0].receive('0{"sid":"s1","pingInterval":25000,"pingTimeout":20000}');
		sockets[0].receive('40');
		assert.equal(sockets[0].sent.length, 50);

		await new Promise((r) => setTimeout(r, 80));
		assert.equal(sockets[0].sent.length, 65);
		pool.close();
	});

	it('DtfSocket сразу переподключается на Socket.IO ERROR (44), не дожидаясь тайм-аута рукопожатия', () => {
		const sockets: FakeWebSocket[] = [];
		const statuses: Array<string | undefined> = [];
		const pool = new DtfSocketPool({
			maxChannelsPerSocket: 10,
			maxTotalChannels: 10,
			createWebSocket: () => {
				const ws = new FakeWebSocket();
				sockets.push(ws);
				return ws;
			},
			onEvent: () => {},
			onStatus: (_status, detail) => statuses.push(detail)
		});
		pool.subscribe('a'.repeat(64));
		sockets[0].receive('0{"sid":"s1","pingInterval":25000,"pingTimeout":20000}');
		sockets[0].receive('44"Invalid namespace"');
		assert.deepEqual(statuses, ['server_error']);
		assert.equal(sockets[0].closed, true);
		pool.close();
	});

	it('createConcurrencyLimiter строго соблюдает лимит при пробуждении из очереди и конкурентном запуске новых задач', async () => {
		const limit = createConcurrencyLimiter(2, 50);
		let active = 0;
		let maxActive = 0;
		let completed = 0;
		const releases: Array<() => void> = [];

		const spawn = () =>
			limit(async () => {
				active++;
				maxActive = Math.max(maxActive, active);
				await new Promise<void>((resolve) => releases.push(resolve));
				active--;
				completed++;
			});

		// Занимаем оба слота и ставим задачу 3 в очередь
		const p1 = spawn();
		const p2 = spawn();
		const p3 = spawn();
		assert.equal(active, 2);

		// Завершаем задачу 1 и в том же тике (до микротаски пробуждения задачи 3) запускаем задачу 4
		releases.shift()!();
		const p4 = spawn();
		await Promise.resolve();
		assert.ok(maxActive <= 2, `active exceeded limit: ${maxActive}`);

		while (releases.length > 0 || completed < 4) {
			const next = releases.shift();
			if (next) next();
			await new Promise((r) => setTimeout(r, 1));
		}
		await Promise.all([p1, p2, p3, p4]);
		assert.equal(completed, 4);
		assert.equal(maxActive, 2);
	});
});

describe('sender <-> registry integration', () => {
	it('синхронизирует snapshot при clock skew, делает resync, backfill каналов, сохраняет /v1/gone при 401 и чистит мёртвые токены', async () => {
		const SENDER_SECRET = 'integration-sender-secret-123456';
		const HASH_1 = 'a'.repeat(64);
		const HASH_2 = 'b'.repeat(64);
		const HASH_3 = 'c'.repeat(64);
		const TOK_DEAD = 'fcm-token-android-dead-000000001';
		const TOK_LIVE = 'fcm-token-android-live-000000002';
		const TOK_THIRD = 'fcm-token-android-live-000000003';

		// ЦОД с часами, убежавшими на +10 секунд вперёд
		let clock = 1_700_000_010_000;
		const env: RegistryEnv = {
			DB: createSqliteD1(),
			SENDER_SECRET,
			now: () => clock
		};

		let failGoneWith401 = false;
		let snapshotCalls = 0;
		const registryFetch: typeof fetch = async (input, init) => {
			assert.equal(init?.redirect, 'error');
			const url = String(input);
			if (url.includes('mode=snapshot')) snapshotCalls++;
			if (failGoneWith401 && url.endsWith('/v1/gone')) {
				return new Response(JSON.stringify({ error: 'Unauthorized' }), { status: 401 });
			}
			const req = new Request(url, init);
			return handleRegistryRequest(req, env);
		};

		const register = (userHash: string, token: string, types?: number[]) =>
			handleRegistryRequest(
				new Request('https://push.redtf.org/v1/devices', {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ userHash, token, platform: 'android', ...(types ? { types } : {}) })
				}),
				env
			);

		assert.equal((await register(HASH_1, TOK_DEAD)).status, 200);

		let inFlight = 0;
		let maxObservedInFlight = 0;
		const sentTokens: string[] = [];
		const sender = createSender(
			{
				registryUrl: 'https://push.redtf.org',
				senderSecret: SENDER_SECRET,
				serviceAccountJson: '',
				pollIntervalMs: 30_000,
				coalesceMs: 10,
				maxChannelsPerSocket: 500,
				maxTotalChannels: 2
			},
			{
				fetchImpl: registryFetch,
				createWebSocket: () => new FakeWebSocket(),
				maxConcurrentFcm: 2,
				maxFcmQueue: 0,
				resyncIntervalMs: 60_000,
				now: () => clock,
				log: () => {},
				fcmClient: {
					async send(token) {
						sentTokens.push(token);
						inFlight++;
						maxObservedInFlight = Math.max(maxObservedInFlight, inFlight);
						await new Promise((r) => setTimeout(r, 5));
						inFlight--;
						if (token === TOK_DEAD) {
							return { ok: false, unregistered: true, status: 404, errorCode: 'UNREGISTERED' };
						}
						return { ok: true, unregistered: false, status: 200 };
					},
					async validate() {
						return { ok: true, unregistered: false, status: 200 };
					}
				}
			}
		);

		// Snapshot выполнен на ЦОД с +10с часами
		await sender.syncOnce();
		await sender.validation();
		assert.equal(sender.store.stats().devices, 1);
		assert.equal(snapshotCalls, 1);

		// Регистрация двух новых устройств на ЦОД с часами -10с: третье не влезает в maxTotalChannels=2
		clock -= 10_000;
		await register(HASH_2, TOK_LIVE, [16]);
		await register(HASH_3, TOK_THIRD);

		await sender.syncOnce();
		await sender.validation();
		assert.equal(sender.store.stats().devices, 3);
		assert.equal(sender.sockets.stats().channels, 2);

		// Отфильтрованное по types устройство (HASH_2 ждёт только type=16) не вызывает fcm.send и не инкрементит dropped
		await sender.dispatchBatch(HASH_2, [{ type: 4, text: 'Реакция' }]);
		assert.equal(sentTokens.length, 0);
		assert.equal(sender.metrics.dropped, 0);

		// 401 на /v1/gone не должен выкидывать мёртвый токен из очереди, а при удалении HASH_1 слот занимает HASH_3 (backfill)
		failGoneWith401 = true;
		await sender.dispatchBatch(HASH_1, [{ type: 16, text: 'Ответ' }]);
		assert.equal(sender.store.getDevices(HASH_1).length, 0);
		assert.equal(sender.sockets.stats().channels, 2);
		assert.equal(sender.goneQueueSize(), 1);
		assert.ok(maxObservedInFlight <= 2);

		// После восстановления авторизации следующий syncOnce доотправляет /v1/gone и через resyncIntervalMs делает новый snapshot
		failGoneWith401 = false;
		clock += 70_000;
		await sender.syncOnce();
		assert.equal(sender.goneQueueSize(), 0);
		assert.equal(snapshotCalls, 2);

		// Проверяем, что в D1 остались только живые устройства
		const snapRes = await handleRegistryRequest(
			new Request('https://push.redtf.org/v1/changes?mode=snapshot', {
				headers: { Authorization: `Bearer ${SENDER_SECRET}` }
			}),
			env
		);
		const snap = (await snapRes.json()) as { items: Array<{ token: string }> };
		assert.deepEqual(
			snap.items.map((i) => i.token).sort(),
			[TOK_LIVE, TOK_THIRD].sort()
		);

		await sender.validation();
		await sender.drain(500);
		sender.close();
	});

	it('корректно синхронизирует мультистраничный snapshot (>500 устройств) и последующую delta', async () => {
		const SENDER_SECRET = 'paging-sender-secret-1234567890';
		let clock = 1_700_000_000_000;
		const env: RegistryEnv = {
			DB: createSqliteD1(),
			SENDER_SECRET,
			now: () => ++clock
		};

		// Заливаем 520 устройств напрямую в БД (2 страницы snapshot по 500 + 20)
		const stmt = env.DB.prepare(
			'INSERT INTO devices (id, user_hash, token, platform, types, secret_hash, created, updated, deleted) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, NULL)'
		);
		const batch = [];
		for (let i = 0; i < 520; i++) {
			const ts = ++clock;
			batch.push(
				stmt.bind(
					`00000000-0000-4000-8000-${String(i).padStart(12, '0')}`,
					i.toString(16).padStart(64, '0'),
					`fcm-token-android-paged-${String(i).padStart(6, '0')}`,
					'android',
					'0'.repeat(64),
					ts,
					ts
				)
			);
		}
		await env.DB.batch(batch);

		let snapshotPages = 0;
		const sender = createSender(
			{
				registryUrl: 'https://push.redtf.org',
				senderSecret: SENDER_SECRET,
				serviceAccountJson: '',
				pollIntervalMs: 30_000,
				coalesceMs: 10,
				maxChannelsPerSocket: 600,
				maxTotalChannels: 600
			},
			{
				fetchImpl: (input, init) => {
					const url = String(input);
					if (url.includes('mode=snapshot')) snapshotPages++;
					return handleRegistryRequest(new Request(url, init), env);
				},
				createWebSocket: () => new FakeWebSocket(),
				now: () => clock,
				log: () => {},
				fcmClient: {
					async send() { return { ok: true, unregistered: false, status: 200 }; },
					async validate() { return { ok: true, unregistered: false, status: 200 }; }
				}
			}
		);

		await sender.syncOnce();
		await sender.validation();
		assert.equal(snapshotPages, 2);
		assert.equal(sender.store.stats().devices, 520);

		// Добавляем 521-е устройство через API и убеждаемся, что delta его подхватывает
		const res = await handleRegistryRequest(
			new Request('https://push.redtf.org/v1/devices', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({
					userHash: 'f'.repeat(64),
					token: 'fcm-token-android-paged-extra-0521',
					platform: 'android'
				})
			}),
			env
		);
		assert.equal(res.status, 200);

		await sender.syncOnce();
		await sender.validation();
		assert.equal(sender.store.stats().devices, 521);
		sender.close();
	});


	const SECRET = 'validate-sender-secret-1234567890';
	const ok = { ok: true, unregistered: false, status: 200 };

	function registryEnv(): RegistryEnv & { register: (userHash: string, token: string) => Promise<Response>; snapshotTokens: () => Promise<string[]> } {
		const env: RegistryEnv = { DB: createSqliteD1(), SENDER_SECRET: SECRET };
		// Каждая регистрация со своего адреса: суточный лимит новых записей здесь не проверяется
		let client = 0;
		return Object.assign(env, {
			register: (userHash: string, token: string) =>
				handleRegistryRequest(
					new Request('https://push.redtf.org/v1/devices', {
						method: 'POST',
						headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': `10.0.0.${++client}` },
						body: JSON.stringify({ userHash, token, platform: 'android' })
					}),
					env
				),
			snapshotTokens: async () => {
				const res = await handleRegistryRequest(
					new Request('https://push.redtf.org/v1/changes?mode=snapshot', { headers: { Authorization: `Bearer ${SECRET}` } }),
					env
				);
				return ((await res.json()) as { items: Array<{ token: string }> }).items.map((i) => i.token).sort();
			}
		});
	}

	function makeSender(env: RegistryEnv, deps: SenderDeps) {
		return createSender(
			{
				registryUrl: 'https://push.redtf.org',
				senderSecret: SECRET,
				serviceAccountJson: '',
				pollIntervalMs: 30_000,
				coalesceMs: 10,
				maxChannelsPerSocket: 500,
				maxTotalChannels: 500
			},
			{
				fetchImpl: (input, init) => handleRegistryRequest(new Request(String(input), init), env),
				createWebSocket: () => new FakeWebSocket(),
				log: () => {},
				...deps
			}
		);
	}

	it('подписывается на канал только после пробной отправки: выдуманные токены удаляет из реестра, чужие отбрасывает у себя, временные отказы и PERMISSION_DENIED повторяет', async () => {
		const env = registryEnv();
		const REAL = 'fcm-token-android-real-0000000001';
		const JUNK = 'junk-token-made-up-by-attacker-01';
		const FOREIGN = 'foreign-project-token-000000000001';
		const FLAKY = 'fcm-token-android-flaky-00000000001';
		const DENIED = 'fcm-token-android-denied-0000000001';
		await env.register('a'.repeat(64), REAL);
		await env.register('e'.repeat(64), DENIED);
		await env.register('b'.repeat(64), JUNK);
		await env.register('c'.repeat(64), FOREIGN);
		await env.register('d'.repeat(64), FLAKY);

		const validated: string[] = [];
		let flakyFailures = 1;
		let deniedFailures = 1;
		const logs: Array<{ event: string; metrics?: Record<string, number | string> }> = [];
		const sender = makeSender(env, {
			log: (event, metrics) => logs.push({ event, metrics }),
			fcmClient: {
				async send() { return ok; },
				async validate(token) {
					validated.push(token);
					if (token === JUNK) return { ok: false, unregistered: true, status: 400, errorCode: 'INVALID_ARGUMENT' };
					if (token === FOREIGN) return { ok: false, unregistered: false, status: 403, errorCode: 'SENDER_ID_MISMATCH' };
					if (token === FLAKY && flakyFailures-- > 0) return { ok: false, unregistered: false, status: 503, retryAfterMs: 0 };
					// Выключенный FCM API: беда ключа, а не токена
					if (token === DENIED && deniedFailures-- > 0) return { ok: false, unregistered: false, status: 403, errorCode: 'PERMISSION_DENIED' };
					return ok;
				}
			}
		});

		await sender.syncOnce();
		// До проверки ни одного канала
		assert.equal(sender.sockets.stats().channels, 0);
		await sender.validation();
		// FLAKY получил 503, DENIED — PERMISSION_DENIED: без повтора внутри прохода оба ждут следующего
		assert.deepEqual(sender.store.stats(), { hashes: 1, devices: 1 });
		assert.equal(sender.sockets.stats().channels, 1);
		assert.equal(sender.pendingValidation(), 2);
		assert.equal(sender.metrics.rejectedTokens, 2);
		assert.deepEqual(logs.find((l) => l.event === 'tokens_rejected')?.metrics, { count: 1, code: 'SENDER_ID_MISMATCH' });
		assert.equal(sender.goneQueueSize(), 0);
		// JUNK удалён из реестра, FOREIGN остался: его отказ мог быть ошибкой ключа на VPS
		assert.deepEqual(await env.snapshotTokens(), [DENIED, FLAKY, FOREIGN, REAL].sort());

		await sender.syncOnce();
		await sender.validation();
		assert.deepEqual(sender.store.stats(), { hashes: 3, devices: 3 });
		assert.equal(sender.pendingValidation(), 0);

		// Повторная регистрация того же токена его не перепроверяет
		const before = validated.length;
		await env.register('a'.repeat(64), REAL);
		await sender.syncOnce();
		await sender.validation();
		assert.equal(validated.length, before);
		sender.close();
	});

	it('пишет в журнал, почему проверка отложена, и после перезапуска не перепроверяет уже проверенные устройства', async () => {
		const env = registryEnv();
		const TOKEN = 'fcm-token-android-trusted-000000001';
		const NEW = 'fcm-token-android-newcomer-00000002';
		await env.register('a'.repeat(64), TOKEN);

		// Ключ Firebase сломан: OAuth отказывает, и это видно в журнале
		const brokenEnv = registryEnv();
		for (let i = 0; i < 30; i++) {
			await brokenEnv.register(i.toString(16).padStart(64, '0'), `fcm-token-android-broken-${String(i).padStart(10, '0')}`);
		}
		const logs: Array<{ event: string; metrics?: Record<string, number | string> }> = [];
		let attempts = 0;
		const broken = makeSender(brokenEnv, {
			log: (event, metrics) => logs.push({ event, metrics }),
			fcmClient: {
				async send() { return ok; },
				async validate() {
					attempts++;
					throw new Error('Google OAuth HTTP 400');
				}
			}
		});
		// До первого снимка ключей нет: пустая память не затрёт кэш на диске
		assert.equal(broken.trustedKeys(), null);
		await broken.syncOnce();
		await broken.validation();
		assert.equal(broken.pendingValidation(), 30);
		// Отложен весь первый пакет: остальные в этот проход не трогаем, чтобы не долбить OAuth
		assert.equal(attempts, 25);
		assert.deepEqual(logs.find((l) => l.event === 'tokens_validation_deferred')?.metrics, { count: 30, reason: 'Google OAuth HTTP 400' });
		broken.close();

		// Первый запуск проверяет токен и отдаёт ключ для кэша на диске
		const validated: string[] = [];
		const fcmClient = {
			async send() { return ok; },
			async validate(token: string) {
				validated.push(token);
				return ok;
			}
		};
		const first = makeSender(env, { fcmClient });
		await first.syncOnce();
		await first.validation();
		const keys = first.trustedKeys() ?? [];
		assert.equal(keys.length, 1);
		first.close();

		// Второй запуск с кэшем подписывается сразу, а новое устройство всё равно проверяет
		await env.register('b'.repeat(64), NEW);
		const second = makeSender(env, { fcmClient, trusted: keys });
		await second.syncOnce();
		assert.equal(second.store.stats().devices, 1);
		assert.equal(second.sockets.stats().channels, 1);
		await second.validation();
		assert.deepEqual(validated, [TOKEN, NEW]);
		assert.equal(second.store.stats().devices, 2);
		second.close();
	});

	it('повторяет отправку после 429/5xx один раз и ждёт паузу вне слота параллелизма', async () => {
		const env = registryEnv();
		await env.register('a'.repeat(64), 'fcm-token-android-slow-000000000001');
		await env.register('a'.repeat(64), 'fcm-token-android-fast-000000000002');
		await env.register('b'.repeat(64), 'fcm-token-android-busy-000000000003');

		const calls: string[] = [];
		const sender = makeSender(env, {
			maxConcurrentFcm: 1,
			fcmClient: {
				async send(token) {
					calls.push(token.split('-')[3]);
					if (token.includes('busy')) return { ok: false, unregistered: false, status: 429, retryAfterMs: 0 };
					if (token.includes('slow') && calls.filter((c) => c === 'slow').length === 1) {
						return { ok: false, unregistered: false, status: 503, retryAfterMs: 30 };
					}
					return ok;
				},
				async validate() { return ok; }
			}
		});
		await sender.syncOnce();
		await sender.validation();

		// Пока slow ждёт 30 мс, единственный слот достаётся fast
		await sender.dispatchBatch('a'.repeat(64), [{ type: 16, text: 'Ответ' }]);
		assert.deepEqual(calls, ['slow', 'fast', 'slow']);
		assert.equal(sender.metrics.sent, 2);

		// Второй 429 подряд — ошибка без дальнейших повторов
		await sender.dispatchBatch('b'.repeat(64), [{ type: 16, text: 'Ответ' }]);
		assert.deepEqual(calls.slice(3), ['busy', 'busy']);
		assert.equal(sender.metrics.fcmErrors, 1);
		sender.close();
	});

	it('при неудачном плановом снимке продолжает применять дельты и повторяет снимок позже', async () => {
		const env = registryEnv();
		await env.register('a'.repeat(64), 'fcm-token-android-first-00000000001');
		let clock = 1_700_000_000_000;
		let failSnapshot = false;
		let snapshots = 0;
		const sender = makeSender(env, {
			now: () => clock,
			resyncIntervalMs: 60_000,
			fetchImpl: async (input, init) => {
				const url = String(input);
				if (url.includes('mode=snapshot')) {
					snapshots++;
					if (failSnapshot) return new Response('{}', { status: 503 });
				}
				return handleRegistryRequest(new Request(url, init), env);
			},
			fcmClient: { async send() { return ok; }, async validate() { return ok; } }
		});

		// Первый снимок обязателен: его ошибка пробрасывается
		failSnapshot = true;
		await assert.rejects(sender.syncOnce(), /Registry HTTP 503/);
		failSnapshot = false;
		await sender.syncOnce();
		await sender.validation();
		assert.equal(sender.store.stats().devices, 1);

		// Плановый снимок падает, но новое устройство приходит дельтой
		failSnapshot = true;
		clock += 61_000;
		await env.register('b'.repeat(64), 'fcm-token-android-second-0000000002');
		await sender.syncOnce();
		await sender.validation();
		assert.equal(sender.store.stats().devices, 2);
		assert.equal(sender.metrics.syncErrors, 1);

		// Следующий опрос до SNAPSHOT_RETRY_MS снимок не трогает
		const before = snapshots;
		clock += 30_000;
		await sender.syncOnce();
		assert.equal(snapshots, before);
		sender.close();
	});
});
