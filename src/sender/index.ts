import { createHash } from 'node:crypto';
import { readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { DtfSocketPool, type WebSocketFactory } from './dtf-socket.ts';
import { FcmClient, parseServiceAccount, type FcmSendResult } from './fcm.ts';
import { BurstCoalescer, buildFcmPayload, parseDtfNotification, type DtfNotificationEvent, type PushPayload } from './format.ts';

const DEFAULT_POLL_INTERVAL_MS = 30_000;
const DEFAULT_COALESCE_MS = 2_000;
const DEFAULT_MAX_CHANNELS_PER_SOCKET = 500;
const DEFAULT_MAX_TOTAL_CHANNELS = 5_000;
const DEFAULT_RESYNC_INTERVAL_MS = 24 * 60 * 60 * 1000;
const STATS_INTERVAL_MS = 10 * 60 * 1000;
/** Файл в STATE_DIRECTORY с ключами проверенных устройств (`trustKey`): сами токены на диск не пишем */
const TRUSTED_FILE = 'trusted.json';
/** Если суточный снимок не удался, до следующей попытки живём на дельтах */
const SNAPSHOT_RETRY_MS = 10 * 60 * 1000;
const REGISTRY_TIMEOUT_MS = 10_000;
/** Не больше MAX_GONE_BATCH реестра (`src/registry/api.ts`) */
export const GONE_BATCH_SIZE = 50;
const MAX_GONE_QUEUE = 1000;
const MAX_CONCURRENT_FCM = 25;
/** Проверка идёт через общий ограничитель FCM пачками, чтобы не занимать очередь рассылки */
const VALIDATE_BATCH = 25;
const MAX_FCM_QUEUE = 1000;
const MAX_SYNC_PAGES = 1000;
const POISON_PILL_STATUSES = new Set([400, 413, 415, 422]);
/** `URL.hostname` отдаёт IPv6 в скобках */
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

export interface ActiveDevice {
	id: string;
	userHash: string;
	token: string;
	types: Set<number> | null;
}

export type RegistryChangeItem =
	| { id: string; userHash: string; deleted: true }
	| { id: string; userHash: string; token: string; platform: string; types: number[] | null; deleted: false };

type ActiveChangeItem = Extract<RegistryChangeItem, { deleted: false }>;

interface ChangesCursor {
	since: number;
	after: string;
}

interface ChangesResponse {
	items: RegistryChangeItem[];
	cursor: ChangesCursor;
	hasMore: boolean;
	watermark?: number;
}

/** Проверенные устройства в памяти отправителя; первое устройство на userHash открывает канал сокета, последнее закрывает */
export class DeviceStore {
	private readonly byId = new Map<string, ActiveDevice>();
	private readonly byHash = new Map<string, Map<string, ActiveDevice>>();
	private readonly onHashAdded: (userHash: string) => void;
	private readonly onHashRemoved: (userHash: string) => void;

	constructor(hooks: { onHashAdded: (userHash: string) => void; onHashRemoved: (userHash: string) => void }) {
		this.onHashAdded = hooks.onHashAdded;
		this.onHashRemoved = hooks.onHashRemoved;
	}

	get(id: string): ActiveDevice | undefined {
		return this.byId.get(id);
	}

	/** `userHash` уже в нижнем регистре: его приводит реестр */
	apply(item: ActiveChangeItem): void {
		const { userHash } = item;
		const prev = this.byId.get(item.id);
		if (prev && prev.userHash !== userHash) this.detachFromHash(prev);

		const next: ActiveDevice = {
			id: item.id,
			userHash,
			token: item.token,
			types: Array.isArray(item.types) ? new Set(item.types) : null
		};
		this.byId.set(next.id, next);

		const group = this.byHash.get(userHash);
		if (group) {
			group.set(next.id, next);
			return;
		}
		this.byHash.set(userHash, new Map([[next.id, next]]));
		this.onHashAdded(userHash);
	}

	/** С `token` удаляет, только если токен не успел смениться (гонка при ротации токена) */
	remove(id: string, token?: string): boolean {
		const existing = this.byId.get(id);
		if (!existing || (token !== undefined && existing.token !== token)) return false;
		this.byId.delete(id);
		this.detachFromHash(existing);
		return true;
	}

	getDevices(userHash: string): ActiveDevice[] {
		const group = this.byHash.get(userHash);
		return group ? [...group.values()] : [];
	}

	devices(): IterableIterator<ActiveDevice> {
		return this.byId.values();
	}

	hashes(): IterableIterator<string> {
		return this.byHash.keys();
	}

	stats(): { hashes: number; devices: number } {
		return { hashes: this.byHash.size, devices: this.byId.size };
	}

	private detachFromHash(device: ActiveDevice): void {
		const group = this.byHash.get(device.userHash);
		if (!group) return;
		group.delete(device.id);
		if (group.size === 0) {
			this.byHash.delete(device.userHash);
			this.onHashRemoved(device.userHash);
		}
	}
}

export interface SenderConfig {
	registryUrl: string;
	senderSecret: string;
	serviceAccountJson: string;
	pollIntervalMs: number;
	coalesceMs: number;
	maxChannelsPerSocket: number;
	maxTotalChannels: number;
	/** Каталог состояния (systemd `StateDirectory=`): кэш проверенных устройств между перезапусками */
	stateDir?: string;
}

/** Ключ проверенного устройства для кэша на диске: меняется вместе с токеном, а сам токен по нему не восстановить */
export function trustKey(id: string, token: string): string {
	return createHash('sha256').update(`${id}\n${token}`).digest('hex');
}

/**
 * Под systemd секреты приходят файлами через `LoadCredential=` (`$CREDENTIALS_DIRECTORY/sender-secret` и `firebase-sa.json`),
 * а не переменными окружения. Без него (локальный запуск) — SENDER_SECRET и GOOGLE_APPLICATION_CREDENTIALS.
 */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): SenderConfig {
	const registryUrl = (env.REGISTRY_URL ?? '').trim().replace(/\/+$/, '');
	const credentials = env.CREDENTIALS_DIRECTORY?.trim();
	const saPath = credentials ? join(credentials, 'firebase-sa.json') : env.GOOGLE_APPLICATION_CREDENTIALS?.trim();

	if (!registryUrl) throw new Error('Missing REGISTRY_URL');
	let parsedUrl: URL;
	try {
		parsedUrl = new URL(registryUrl);
	} catch {
		throw new Error('Invalid REGISTRY_URL');
	}
	if (parsedUrl.protocol !== 'https:' && !(parsedUrl.protocol === 'http:' && LOOPBACK_HOSTS.has(parsedUrl.hostname))) {
		throw new Error('REGISTRY_URL must use https (http is allowed only for localhost)');
	}
	if (parsedUrl.username || parsedUrl.password || parsedUrl.search || parsedUrl.hash) {
		throw new Error('Invalid REGISTRY_URL: credentials, query, and hash are not allowed');
	}
	const senderSecret = (credentials ? readFileSync(join(credentials, 'sender-secret'), 'utf8') : (env.SENDER_SECRET ?? '')).trim();
	if (!senderSecret) throw new Error('Missing SENDER_SECRET');
	if (!saPath) throw new Error('Missing GOOGLE_APPLICATION_CREDENTIALS');
	const serviceAccountJson = readFileSync(saPath, 'utf8');

	const numEnv = (name: string, fallback: number, min: number) => {
		const raw = env[name]?.trim();
		if (!raw) return fallback;
		const parsed = Number(raw);
		if (!Number.isFinite(parsed) || parsed < min) {
			throw new Error(`Invalid ${name}: expected number >= ${min}`);
		}
		return Math.trunc(parsed);
	};

	return {
		registryUrl,
		senderSecret,
		serviceAccountJson,
		pollIntervalMs: numEnv('POLL_INTERVAL_MS', DEFAULT_POLL_INTERVAL_MS, 1_000),
		coalesceMs: numEnv('COALESCE_MS', DEFAULT_COALESCE_MS, 0),
		maxChannelsPerSocket: numEnv('MAX_CHANNELS_PER_SOCKET', DEFAULT_MAX_CHANNELS_PER_SOCKET, 1),
		maxTotalChannels: numEnv('MAX_TOTAL_CHANNELS', DEFAULT_MAX_TOTAL_CHANNELS, 1),
		stateDir: env.STATE_DIRECTORY?.trim() || undefined
	};
}

/**
 * Ограничитель параллелизма с прямой передачей слота в очереди (без окна гонки на пробуждении).
 * `undefined` — очередь переполнена и задача не запускалась.
 */
export function createConcurrencyLimiter(limit: number, maxQueue = MAX_FCM_QUEUE) {
	let active = 0;
	const queue: Array<() => void> = [];
	return async function run<T>(fn: () => Promise<T>): Promise<T | undefined> {
		if (active < limit) {
			active++;
		} else {
			if (queue.length >= maxQueue) return undefined;
			await new Promise<void>((resolve) => queue.push(resolve));
		}
		try {
			return await fn();
		} finally {
			const next = queue.shift();
			if (next) next();
			else active--;
		}
	};
}

function safeErrorReason(err: unknown): string {
	if (!(err instanceof Error)) return 'unknown';
	if (err.message.startsWith('Google OAuth') || err.message.startsWith('Registry ')) return err.message;
	return err.name || 'Error';
}

function defaultLog(event: string, metrics: Record<string, number | string> = {}): void {
	console.log(JSON.stringify({ ts: new Date().toISOString(), event, ...metrics }));
}

export interface SenderDeps {
	fetchImpl?: typeof fetch;
	createWebSocket?: WebSocketFactory;
	fcmClient?: {
		send(deviceToken: string, payload: PushPayload): Promise<FcmSendResult>;
		validate(deviceToken: string): Promise<FcmSendResult>;
	};
	log?: (event: string, metrics?: Record<string, number | string>) => void;
	maxConcurrentFcm?: number;
	maxFcmQueue?: number;
	resyncIntervalMs?: number;
	now?: () => number;
	/** Ключи `trustKey` устройств, проверенных до перезапуска */
	trusted?: Iterable<string>;
}

export function createSender(config: SenderConfig, deps: SenderDeps = {}) {
	const fetchImpl = deps.fetchImpl ?? fetch;
	const log = deps.log ?? defaultLog;
	const now = deps.now ?? Date.now;
	const resyncIntervalMs = deps.resyncIntervalMs ?? DEFAULT_RESYNC_INTERVAL_MS;
	const fcm = deps.fcmClient ?? new FcmClient(parseServiceAccount(config.serviceAccountJson), { fetchImpl, now });
	const limitFcm = createConcurrencyLimiter(deps.maxConcurrentFcm ?? MAX_CONCURRENT_FCM, deps.maxFcmQueue ?? MAX_FCM_QUEUE);

	const metrics = {
		sent: 0,
		unregistered: 0,
		fcmErrors: 0,
		dropped: 0,
		rejectedTokens: 0,
		goneDropped: 0,
		syncErrors: 0
	};

	const goneQueue = new Set<string>();
	/** Устройства с новым токеном ждут пробной отправки: до неё их нет ни в памяти, ни в подписках сокета */
	const pendingValidation = new Map<string, ActiveChangeItem>();
	const activeDispatches = new Set<Promise<void>>();
	/** Нужен только первому снимку после запуска: иначе рестарт заново проверял бы все токены, и пуши ждали бы своей очереди */
	const trusted = new Set(deps.trusted ?? []);
	let goneFlushPromise: Promise<void> | null = null;
	let validation: Promise<void> | null = null;

	async function registryFetch(path: string, init: RequestInit = {}): Promise<Response> {
		const headers: Record<string, string> = {
			Authorization: `Bearer ${config.senderSecret}`,
			...(init.headers as Record<string, string> | undefined)
		};
		return fetchImpl(`${config.registryUrl}${path}`, {
			...init,
			headers,
			redirect: 'error',
			signal: AbortSignal.timeout(REGISTRY_TIMEOUT_MS)
		});
	}

	function enqueueGone(tokens: string[]): void {
		let overflow = 0;
		for (const token of tokens) {
			if (goneQueue.has(token)) continue;
			if (goneQueue.size >= MAX_GONE_QUEUE) {
				overflow++;
				continue;
			}
			goneQueue.add(token);
		}
		if (overflow > 0) {
			metrics.goneDropped += overflow;
			log('gone_queue_overflow', { dropped: overflow, queued: goneQueue.size });
		}
	}

	async function reportGone(tokens: string[]): Promise<void> {
		enqueueGone(tokens);
		if (goneFlushPromise) return goneFlushPromise;
		if (goneQueue.size === 0) return;

		goneFlushPromise = (async () => {
			while (goneQueue.size > 0) {
				const batch = [...goneQueue].slice(0, GONE_BATCH_SIZE);
				for (const token of batch) goneQueue.delete(token);
				try {
					const res = await registryFetch('/v1/gone', {
						method: 'POST',
						headers: { 'Content-Type': 'application/json' },
						body: JSON.stringify({ tokens: batch })
					});
					await res.body?.cancel().catch(() => {});
					if (!res.ok) {
						// Только ошибки формата батча считаем poison pill; 401/403/429/5xx сохраняем в очереди
						if (POISON_PILL_STATUSES.has(res.status)) {
							log('gone_rejected', { status: res.status, dropped: batch.length });
							continue;
						}
						enqueueGone(batch);
						log('gone_failed', { status: res.status, queued: goneQueue.size });
						break;
					}
				} catch {
					enqueueGone(batch);
					log('gone_error', { queued: goneQueue.size });
					break;
				}
			}
		})().finally(() => {
			goneFlushPromise = null;
		});

		return goneFlushPromise;
	}

	/**
	 * Запрос к FCM через общий ограничитель. DTF не повторяет события, поэтому после 429/5xx
	 * делаем один повтор, а паузу перед ним ждём вне слота. `undefined` — очередь переполнена.
	 */
	async function callFcm(request: () => Promise<FcmSendResult>): Promise<FcmSendResult | undefined> {
		const first = await limitFcm(request);
		if (first?.retryAfterMs === undefined) return first;
		await new Promise((r) => setTimeout(r, first.retryAfterMs));
		return limitFcm(request);
	}

	async function dispatchBatch(userHash: string, events: DtfNotificationEvent[]): Promise<void> {
		const devices = store.getDevices(userHash);
		if (devices.length === 0) return;

		const deadTokens: string[] = [];
		const task = (async () => {
			await Promise.all(
				devices.map(async (device) => {
					const matched = device.types ? events.filter((ev) => device.types!.has(ev.type)) : events;
					const payload = buildFcmPayload(matched);
					if (!payload) return;

					try {
						const result = await callFcm(() => fcm.send(device.token, payload));
						if (!result) {
							metrics.dropped++;
						} else if (result.ok) {
							metrics.sent++;
						} else if (result.unregistered) {
							metrics.unregistered++;
							store.remove(device.id, device.token);
							deadTokens.push(device.token);
						} else {
							metrics.fcmErrors++;
							log('fcm_rejected', { status: result.status, code: result.errorCode ?? 'unknown' });
						}
					} catch (err) {
						metrics.fcmErrors++;
						log('fcm_network_error', { reason: safeErrorReason(err) });
					}
				})
			);

			if (deadTokens.length > 0) {
				await reportGone(deadTokens);
			}
		})();

		activeDispatches.add(task);
		try {
			await task;
		} finally {
			activeDispatches.delete(task);
		}
	}

	/** Изменение из реестра: известный токен применяем сразу, новый — только после пробной отправки */
	function applyChange(item: RegistryChangeItem): void {
		// Сообщение FCM собирается под Android: другие платформы реестр пока не принимает, и отправитель их не обслуживает
		if (item.deleted || item.platform !== 'android') {
			pendingValidation.delete(item.id);
			store.remove(item.id);
			return;
		}
		if (store.get(item.id)?.token === item.token || (trusted.size > 0 && trusted.delete(trustKey(item.id, item.token)))) {
			pendingValidation.delete(item.id);
			store.apply(item);
			return;
		}
		store.remove(item.id);
		pendingValidation.set(item.id, item);
	}

	/** Полный снимок: применяет записи и забывает те, которых в реестре больше нет */
	function applySnapshot(items: RegistryChangeItem[]): void {
		const seen = new Set(items.map((item) => item.id));
		for (const item of items) applyChange(item);
		for (const { id } of [...store.devices()]) if (!seen.has(id)) store.remove(id);
		for (const id of [...pendingValidation.keys()]) if (!seen.has(id)) pendingValidation.delete(id);
	}

	/**
	 * Регистрация в реестре анонимна, поэтому каждый новый токен проверяем пробной отправкой (`validate_only`)
	 * и только потом подписываемся на канал. `UNREGISTERED` и негодный токен уходят в /v1/gone.
	 * Прочие отказы (например, `SENDER_ID_MISMATCH` — токен чужого проекта Firebase) отбрасываем только у себя:
	 * ошибка ключа на VPS не должна стирать реестр, а суточный снимок проверит такие записи заново.
	 * Сетевые ошибки, отказ OAuth, 401, `PERMISSION_DENIED` (выключен FCM API или у ключа нет роли), 429 и 5xx
	 * оставляют запись в очереди до следующего прохода (`later:<причина>`). Повтора внутри прохода нет: его сделает следующий.
	 */
	async function validateItem(item: ActiveChangeItem): Promise<'ok' | 'gone' | 'stale' | `rejected:${string}` | `later:${string}`> {
		let result: FcmSendResult | undefined;
		try {
			result = await limitFcm(() => fcm.validate(item.token));
		} catch (err) {
			return `later:${safeErrorReason(err)}`;
		}
		if (!result) return 'later:queue_full';
		// `SENDER_ID_MISMATCH` тоже приходит с 403, но это беда одного токена: различаем по коду, а не по статусу
		if (result.status === 401 || result.retryAfterMs !== undefined || result.errorCode === 'PERMISSION_DENIED') {
			return `later:fcm_${result.status}${result.errorCode ? `_${result.errorCode}` : ''}`;
		}
		// Пока шла проверка, запись сменилась: новую версию проверит следующий проход
		if (pendingValidation.get(item.id) !== item) return 'stale';
		pendingValidation.delete(item.id);
		if (result.ok) {
			store.apply(item);
			return 'ok';
		}
		return result.unregistered ? 'gone' : `rejected:${result.errorCode ?? `fcm_${result.status}`}`;
	}

	/** Один проход по очереди проверки в фоне: цикл опроса его не ждёт */
	function validatePending(): Promise<void> {
		validation ??= (async () => {
			const items = [...pendingValidation.values()];
			const dead: string[] = [];
			let rejected = 0;
			let deferred = 0;
			let reason = '';
			let code = '';
			for (let i = 0; i < items.length; i += VALIDATE_BATCH) {
				const chunk = items.slice(i, i + VALIDATE_BATCH);
				const verdicts = await Promise.all(chunk.map(validateItem));
				verdicts.forEach((verdict, j) => {
					if (verdict === 'gone') dead.push(chunk[j].token);
					else if (verdict.startsWith('rejected:')) {
						rejected++;
						code = verdict.slice('rejected:'.length);
					} else if (verdict.startsWith('later:')) {
						deferred++;
						reason = verdict.slice('later:'.length);
					}
				});
				// Отложен весь пакет — беда общая (ключ Firebase, OAuth, перегрузка FCM): остальные пакеты дождутся следующего прохода
				if (verdicts.every((verdict) => verdict.startsWith('later:'))) {
					deferred += items.length - i - chunk.length;
					break;
				}
			}
			metrics.rejectedTokens += dead.length + rejected;
			if (rejected > 0) log('tokens_rejected', { count: rejected, code });
			// Без этой строки сломанный ключ Firebase незаметен: подписок нет, а в журнале тихо
			if (deferred > 0) log('tokens_validation_deferred', { count: deferred, reason });
			if (dead.length > 0) await reportGone(dead);
		})().finally(() => {
			validation = null;
		});
		return validation;
	}

	const coalescer = new BurstCoalescer(config.coalesceMs, (userHash, events) => {
		dispatchBatch(userHash, events).catch((err) => {
			log('dispatch_error', { reason: safeErrorReason(err) });
		});
	});

	let limitWarned = false;
	const sockets = new DtfSocketPool({
		maxChannelsPerSocket: config.maxChannelsPerSocket,
		maxTotalChannels: config.maxTotalChannels,
		createWebSocket: deps.createWebSocket,
		onEvent(userHash, raw) {
			const event = parseDtfNotification(raw);
			if (event) coalescer.push(userHash, event);
		},
		onStatus(status, detail) {
			log(`dtf_socket_${status}`, { ...(detail ? { detail } : {}), ...sockets.stats() });
		},
		onLimitReached() {
			if (!limitWarned) {
				limitWarned = true;
				log('dtf_channel_limit_reached', { maxTotalChannels: config.maxTotalChannels });
			}
		}
	});

	const store = new DeviceStore({
		onHashAdded: (hash) => sockets.subscribe(hash),
		onHashRemoved: (hash) => {
			coalescer.drop(hash);
			sockets.unsubscribe(hash);
			// Если ранее каналы не влезли в maxTotalChannels, подписываем их на освободившиеся слоты
			if (sockets.stats().channels < store.stats().hashes) {
				for (const candidate of store.hashes()) {
					if (!sockets.subscribe(candidate)) break;
				}
			}
			if (sockets.stats().channels === store.stats().hashes) {
				limitWarned = false;
			}
		}
	});

	let cursor: ChangesCursor = { since: 0, after: '' };
	/** 0 — снимка ещё не было: без него работать нельзя */
	let nextSnapshotAt = 0;

	async function fetchPage(mode: 'snapshot' | 'delta', pageCursor: ChangesCursor): Promise<ChangesResponse> {
		const params = new URLSearchParams({ mode, since: String(pageCursor.since) });
		if (pageCursor.after) params.set('after', pageCursor.after);
		const res = await registryFetch(`/v1/changes?${params.toString()}`);
		if (!res.ok) {
			await res.body?.cancel().catch(() => {});
			throw new Error(`Registry HTTP ${res.status}`);
		}
		return (await res.json()) as ChangesResponse;
	}

	async function paginateChanges(
		mode: 'snapshot' | 'delta',
		startCursor: ChangesCursor,
		onPage: (page: ChangesResponse) => void
	): Promise<{ cursor: ChangesCursor; completed: boolean }> {
		let current = startCursor;
		for (let pages = 0; pages < MAX_SYNC_PAGES; pages++) {
			const page = await fetchPage(mode, current);
			onPage(page);
			const sameCursor = page.cursor.since === current.since && page.cursor.after === current.after;
			current = page.cursor;
			if (!page.hasMore) return { cursor: current, completed: true };
			if (sameCursor) throw new Error(`Registry ${mode} cursor did not advance`);
		}
		return { cursor: current, completed: false };
	}

	async function loadSnapshot(): Promise<void> {
		let watermark: number | undefined;
		const snapshotItems: RegistryChangeItem[] = [];
		const { cursor: endCursor, completed } = await paginateChanges('snapshot', { since: 0, after: '' }, (page) => {
			if (watermark === undefined && typeof page.watermark === 'number') watermark = page.watermark;
			snapshotItems.push(...page.items);
		});
		if (!completed) throw new Error('Registry snapshot exceeded page limit');

		applySnapshot(snapshotItems);
		trusted.clear();
		// Якорь из БД (COALESCE(MAX(updated), 0)) не зависит от рассинхрона часов между ЦОД CF;
		// при after = '' условие (updated, id) > (anchor, '') включает все записи с updated >= anchor
		cursor = { since: watermark ?? endCursor.since, after: '' };
		log('registry_snapshot', { loaded: snapshotItems.length, pending: pendingValidation.size, ...store.stats(), ...sockets.stats() });
	}

	async function applyDelta(): Promise<void> {
		let applied = 0;
		const { cursor: nextCursor } = await paginateChanges('delta', cursor, (page) => {
			for (const item of page.items) applyChange(item);
			applied += page.items.length;
		});
		cursor = nextCursor;
		if (applied > 0) {
			log('registry_delta', { applied, pending: pendingValidation.size, ...store.stats(), ...sockets.stats() });
		}
	}

	async function syncOnce(): Promise<void> {
		if (now() < nextSnapshotAt) {
			await applyDelta();
		} else {
			try {
				await loadSnapshot();
				nextSnapshotAt = now() + resyncIntervalMs;
			} catch (err) {
				if (nextSnapshotAt === 0) throw err;
				// Плановый снимок не удался: состояние уже есть, продолжаем на дельтах и повторим снимок позже
				nextSnapshotAt = now() + SNAPSHOT_RETRY_MS;
				metrics.syncErrors++;
				log('registry_snapshot_error', { reason: safeErrorReason(err) });
				await applyDelta();
			}
		}

		validatePending().catch((err) => {
			log('validation_error', { reason: safeErrorReason(err) });
		});
		if (goneQueue.size > 0) {
			await reportGone([]);
		}
	}

	/** Мягкое завершение: закрывает сокеты, сбрасывает буфер всплесков, ждёт текущие FCM-запросы и досылает /v1/gone */
	async function drain(timeoutMs = 2_000): Promise<void> {
		sockets.close();
		coalescer.flushAll();
		const deadline = new Promise<void>((r) => setTimeout(r, timeoutMs));
		await Promise.race([
			(async () => {
				await Promise.allSettled([...activeDispatches]);
				await reportGone([]);
			})(),
			deadline
		]);
	}

	function close(): void {
		coalescer.clear();
		sockets.close();
	}

	return {
		store,
		sockets,
		metrics,
		syncOnce,
		dispatchBatch,
		/** Текущий проход проверки токенов (для тестов) */
		validation: () => validation ?? Promise.resolve(),
		pendingValidation: () => pendingValidation.size,
		/** Ключи проверенных устройств для кэша на диске; `null`, пока не было снимка: пустая память не должна затереть кэш */
		trustedKeys: () => (nextSnapshotAt === 0 ? null : Array.from(store.devices(), (device) => trustKey(device.id, device.token))),
		flushGone: () => reportGone([]),
		goneQueueSize: () => goneQueue.size,
		drain,
		close
	};
}

function readTrusted(file: string): string[] {
	try {
		const parsed: unknown = JSON.parse(readFileSync(file, 'utf8'));
		return Array.isArray(parsed) ? parsed.filter((key): key is string => typeof key === 'string') : [];
	} catch {
		return [];
	}
}

function writeTrusted(file: string, keys: string[]): void {
	try {
		writeFileSync(`${file}.tmp`, JSON.stringify(keys));
		renameSync(`${file}.tmp`, file);
	} catch (err) {
		defaultLog('trusted_save_error', { reason: safeErrorReason(err) });
	}
}

async function runSender(config: SenderConfig): Promise<void> {
	const trustedFile = config.stateDir ? join(config.stateDir, TRUSTED_FILE) : undefined;
	const sender = createSender(config, { trusted: trustedFile ? readTrusted(trustedFile) : [] });
	const saveTrusted = () => {
		const keys = sender.trustedKeys();
		if (trustedFile && keys) writeTrusted(trustedFile, keys);
	};

	let stopped = false;
	let pollTimer: ReturnType<typeof setTimeout> | undefined;
	let statsTimer: ReturnType<typeof setInterval> | undefined;

	const shutdown = async (signal: string) => {
		if (stopped) return;
		stopped = true;
		defaultLog('sender_stopping', { signal, goneQueue: sender.goneQueueSize(), ...sender.metrics });
		clearTimeout(pollTimer);
		clearInterval(statsTimer);
		await sender.drain(2_000).catch(() => {});
		saveTrusted();
		sender.close();
		process.exit(0);
	};

	process.on('SIGINT', () => void shutdown('SIGINT'));
	process.on('SIGTERM', () => void shutdown('SIGTERM'));

	async function pollLoop(): Promise<void> {
		try {
			await sender.syncOnce();
		} catch (e) {
			sender.metrics.syncErrors++;
			defaultLog('registry_sync_error', { reason: safeErrorReason(e) });
		} finally {
			if (!stopped) {
				pollTimer = setTimeout(() => {
					pollTimer = undefined;
					pollLoop().catch(() => {});
				}, config.pollIntervalMs);
			}
		}
	}

	defaultLog('sender_starting', { pollIntervalMs: config.pollIntervalMs, coalesceMs: config.coalesceMs });
	await pollLoop();

	if (!stopped) {
		statsTimer = setInterval(() => {
			saveTrusted();
			defaultLog('stats', {
				...sender.store.stats(),
				...sender.sockets.stats(),
				pending: sender.pendingValidation(),
				goneQueue: sender.goneQueueSize(),
				...sender.metrics
			});
		}, STATS_INTERVAL_MS);
	}
}

// Запускаем демона только при прямом старте файла (не при импорте в тестах)
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	let config: SenderConfig;
	try {
		config = loadConfig();
	} catch (err) {
		defaultLog('sender_config_error', { message: err instanceof Error ? err.message : 'unknown' });
		process.exit(1);
	}
	runSender(config).catch((err) => {
		defaultLog('sender_fatal', { reason: safeErrorReason(err) });
		process.exit(1);
	});
}
