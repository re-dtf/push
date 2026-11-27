const DEFAULT_WS_URL = 'wss://ws-sio.dtf.ru/socket.io/?EIO=3&transport=websocket';
const HANDSHAKE_TIMEOUT_MS = 15_000;
const DEFAULT_PING_INTERVAL_MS = 25_000;
const DEFAULT_PING_TIMEOUT_MS = 20_000;
const BASE_RECONNECT_MS = 1_000;
const MAX_RECONNECT_MS = 30_000;
/** Backoff сбрасываем, только если соединение продержалось столько: иначе сервер, который сразу рвёт связь, получит переподключение раз в секунду */
const STABLE_CONNECTION_MS = 60_000;
const SUBSCRIBE_BATCH_SIZE = 50;
const SUBSCRIBE_BATCH_DELAY_MS = 50;
const MOBILE_PREFIX = 'mobile:';

export interface WebSocketLike {
	readonly readyState: number;
	onmessage: ((ev: { data: unknown }) => void) | null;
	onerror: ((ev: unknown) => void) | null;
	onclose: ((ev: unknown) => void) | null;
	send(data: string): void;
	close(): void;
}

export type WebSocketFactory = (url: string) => WebSocketLike;

export interface DtfSocketOptions {
	wsUrl?: string;
	createWebSocket?: WebSocketFactory;
	onEvent: (userHash: string, data: Record<string, unknown>) => void;
	onStatus?: (status: 'ready' | 'disconnected', detail?: string) => void;
}

type SocketState = 'idle' | 'connecting' | 'eio_open' | 'ready' | 'closed';
type TimerName = 'connect' | 'ping' | 'pong' | 'reconnect' | 'subscribe';

function clampMs(value: unknown, min: number, max: number, fallback: number): number {
	return typeof value === 'number' && Number.isFinite(value)
		? Math.min(max, Math.max(min, Math.trunc(value)))
		: fallback;
}

/**
 * Одно Engine.IO v3 / Socket.IO соединение к `ws-sio.dtf.ru`, держащее набор каналов `mobile:{userHash}`.
 * Ping шлёт клиент (`2` → `3`), при обрыве переподключается с экспоненциальным backoff и переподписывается.
 */
export class DtfSocket {
	private readonly wsUrl: string;
	private readonly createWebSocket: WebSocketFactory;
	private readonly onEvent: (userHash: string, data: Record<string, unknown>) => void;
	private readonly onStatus?: (status: 'ready' | 'disconnected', detail?: string) => void;
	private readonly hashes = new Set<string>();
	private readonly timers: Partial<Record<TimerName, ReturnType<typeof setTimeout>>> = {};

	private ws: WebSocketLike | null = null;
	private state: SocketState = 'idle';
	private gen = 0;
	private pingIntervalMs = DEFAULT_PING_INTERVAL_MS;
	private pingTimeoutMs = DEFAULT_PING_TIMEOUT_MS;
	private reconnectAttempts = 0;
	private readyAt = 0;
	private stopped = false;

	constructor(options: DtfSocketOptions) {
		this.wsUrl = options.wsUrl ?? DEFAULT_WS_URL;
		this.createWebSocket = options.createWebSocket ?? ((url) => new WebSocket(url) as unknown as WebSocketLike);
		this.onEvent = options.onEvent;
		this.onStatus = options.onStatus;
	}

	get size(): number {
		return this.hashes.size;
	}

	get isReady(): boolean {
		return this.state === 'ready';
	}

	add(hash: string): void {
		if (this.stopped || this.hashes.has(hash)) return;
		this.hashes.add(hash);
		if (this.state === 'ready') {
			this.sendPacket('subscribe', { channel: `${MOBILE_PREFIX}${hash}` });
		} else if (this.state === 'idle') {
			this.connect();
		}
	}

	remove(hash: string): void {
		if (!this.hashes.delete(hash)) return;
		if (this.hashes.size === 0) {
			this.teardown();
			return;
		}
		if (this.state === 'ready') {
			this.sendPacket('unsubscribe', { channel: `${MOBILE_PREFIX}${hash}` });
		}
	}

	close(): void {
		this.stopped = true;
		this.hashes.clear();
		this.teardown();
	}

	private setTimer(name: TimerName, fn: () => void, ms: number): void {
		this.clearTimer(name);
		this.timers[name] = setTimeout(() => {
			delete this.timers[name];
			fn();
		}, ms);
	}

	private clearTimer(name: TimerName): void {
		const timer = this.timers[name];
		if (timer !== undefined) {
			clearTimeout(timer);
			delete this.timers[name];
		}
	}

	private clearTimers(keepReconnect = false): void {
		this.clearTimer('connect');
		this.clearTimer('ping');
		this.clearTimer('pong');
		this.clearTimer('subscribe');
		if (!keepReconnect) this.clearTimer('reconnect');
	}

	private emitStatus(status: 'ready' | 'disconnected', detail?: string): void {
		try {
			this.onStatus?.(status, detail);
		} catch {}
	}

	private detach(target: WebSocketLike | null): void {
		if (!target) return;
		target.onmessage = null;
		target.onerror = null;
		target.onclose = null;
		try {
			if (target.readyState === 0 || target.readyState === 1) target.close();
		} catch {}
	}

	private teardown(): void {
		if (!this.ws && this.state === 'idle' && this.timers.reconnect === undefined) return;
		this.gen++;
		this.clearTimers();
		const old = this.ws;
		this.ws = null;
		this.state = 'idle';
		this.reconnectAttempts = 0;
		this.detach(old);
	}

	private sendRaw(frame: string, gen = this.gen): boolean {
		if (gen !== this.gen || !this.ws) return false;
		if (this.ws.readyState !== 1) {
			this.handleDisconnect(gen, 'not_open');
			return false;
		}
		try {
			this.ws.send(frame);
			return true;
		} catch {
			this.handleDisconnect(gen, 'send_error');
			return false;
		}
	}

	private sendPacket(eventName: string, payload: unknown, gen = this.gen): boolean {
		return this.sendRaw(`42${JSON.stringify([eventName, payload])}`, gen);
	}

	private subscribeAllBatched(gen: number): void {
		this.clearTimer('subscribe');
		const queue = [...this.hashes];
		let offset = 0;
		const sendChunk = () => {
			if (gen !== this.gen || this.state !== 'ready') return;
			const end = Math.min(queue.length, offset + SUBSCRIBE_BATCH_SIZE);
			for (; offset < end; offset++) {
				const hash = queue[offset];
				if (!this.hashes.has(hash)) continue;
				if (!this.sendPacket('subscribe', { channel: `${MOBILE_PREFIX}${hash}` }, gen)) return;
			}
			if (offset < queue.length) {
				this.setTimer('subscribe', sendChunk, SUBSCRIBE_BATCH_DELAY_MS);
			}
		};
		sendChunk();
	}

	private schedulePing(gen: number): void {
		if (gen !== this.gen || (this.state !== 'eio_open' && this.state !== 'ready')) return;
		this.setTimer('ping', () => this.sendPing(gen), this.pingIntervalMs);
	}

	private sendPing(gen: number): void {
		if (gen !== this.gen || (this.state !== 'eio_open' && this.state !== 'ready')) return;
		if (!this.sendRaw('2', gen)) return;
		this.setTimer('pong', () => this.handleDisconnect(gen, 'pong_timeout'), this.pingTimeoutMs);
	}

	private scheduleReconnect(): void {
		if (this.stopped || this.hashes.size === 0 || this.timers.reconnect !== undefined) return;
		const exp = Math.min(this.reconnectAttempts, 10);
		const base = Math.min(MAX_RECONNECT_MS, BASE_RECONNECT_MS * Math.pow(2, exp));
		this.reconnectAttempts++;
		const delay = Math.round(base * (0.75 + Math.random() * 0.5));
		const gen = this.gen;
		this.setTimer(
			'reconnect',
			() => {
				if (gen !== this.gen || this.stopped || this.hashes.size === 0) return;
				this.connect();
			},
			delay
		);
	}

	private handleDisconnect(gen: number, reason: string): void {
		if (gen !== this.gen) return;
		if (this.state === 'ready' && Date.now() - this.readyAt >= STABLE_CONNECTION_MS) this.reconnectAttempts = 0;
		this.gen++;
		this.clearTimers(true);

		const old = this.ws;
		this.ws = null;
		this.detach(old);

		if (this.stopped || this.hashes.size === 0) {
			this.state = 'idle';
			this.reconnectAttempts = 0;
			return;
		}

		this.state = 'closed';
		this.emitStatus('disconnected', reason);
		this.scheduleReconnect();
	}

	private handleMessage(gen: number, raw: unknown): void {
		if (gen !== this.gen || typeof raw !== 'string') return;

		if (raw.startsWith('0')) {
			if (this.state !== 'connecting') return;
			let info: Record<string, unknown> = {};
			try {
				const parsed = JSON.parse(raw.slice(1));
				if (parsed && typeof parsed === 'object') info = parsed as Record<string, unknown>;
			} catch {
				this.handleDisconnect(gen, 'bad_handshake');
				return;
			}
			this.pingIntervalMs = clampMs(info.pingInterval, 5_000, 120_000, DEFAULT_PING_INTERVAL_MS);
			this.pingTimeoutMs = clampMs(info.pingTimeout, 5_000, 60_000, DEFAULT_PING_TIMEOUT_MS);
			this.state = 'eio_open';
			this.schedulePing(gen);
			return;
		}

		if (raw === '2') {
			this.sendRaw('3', gen);
			return;
		}

		if (raw === '3') {
			this.clearTimer('pong');
			this.schedulePing(gen);
			return;
		}

		if (raw === '1' || raw === '41') {
			this.handleDisconnect(gen, 'server_close');
			return;
		}

		// Socket.IO ERROR: сервер отказал в подключении, ждать тайм-аута рукопожатия незачем
		if (raw.startsWith('44')) {
			this.handleDisconnect(gen, 'server_error');
			return;
		}

		if (raw === '40' || raw.startsWith('40{')) {
			if (this.state !== 'connecting' && this.state !== 'eio_open') return;
			this.clearTimer('connect');
			this.state = 'ready';
			this.readyAt = Date.now();
			this.subscribeAllBatched(gen);
			if (gen === this.gen && this.state === 'ready') {
				this.emitStatus('ready');
			}
			return;
		}

		if (raw.startsWith('42')) {
			let parsed: unknown;
			try {
				parsed = JSON.parse(raw.slice(2));
			} catch {
				return;
			}
			if (!Array.isArray(parsed) || parsed.length < 2 || parsed[0] !== 'event') return;
			const envelope = parsed[1];
			if (!envelope || typeof envelope !== 'object') return;
			const { channel, data } = envelope as Record<string, unknown>;
			if (typeof channel !== 'string' || !channel.startsWith(MOBILE_PREFIX)) return;
			if (!data || typeof data !== 'object' || Array.isArray(data)) return;

			const userHash = channel.slice(MOBILE_PREFIX.length).toLowerCase();
			if (!this.hashes.has(userHash)) return;
			try {
				this.onEvent(userHash, data as Record<string, unknown>);
			} catch {}
		}
	}

	private connect(): void {
		if (this.stopped || this.hashes.size === 0) return;
		if (this.state === 'connecting' || this.state === 'eio_open' || this.state === 'ready') return;

		this.clearTimer('reconnect');

		const gen = ++this.gen;
		this.state = 'connecting';

		let socket: WebSocketLike;
		try {
			socket = this.createWebSocket(this.wsUrl);
		} catch {
			this.handleDisconnect(gen, 'ctor_error');
			return;
		}
		this.ws = socket;

		this.setTimer('connect', () => this.handleDisconnect(gen, 'handshake_timeout'), HANDSHAKE_TIMEOUT_MS);

		socket.onmessage = (ev) => this.handleMessage(gen, ev.data);
		socket.onerror = () => this.handleDisconnect(gen, 'ws_error');
		socket.onclose = () => this.handleDisconnect(gen, 'ws_close');
	}
}

export interface DtfSocketPoolOptions extends DtfSocketOptions {
	maxChannelsPerSocket: number;
	maxTotalChannels: number;
	onLimitReached?: () => void;
}

/**
 * Пул соединений к DTF: пока хешей меньше `maxChannelsPerSocket`,
 * держит ровно один сокет; при росте делит подписки по нескольким соединениям в пределах `maxTotalChannels`.
 * При удалении хешей сокеты не перебалансируются: пустой сокет закрывается и убирается из пула.
 */
export class DtfSocketPool {
	private readonly maxChannelsPerSocket: number;
	private readonly maxTotalChannels: number;
	private readonly onLimitReached?: () => void;
	private readonly options: DtfSocketOptions;
	private readonly sockets: DtfSocket[] = [];
	private readonly hashToSocket = new Map<string, DtfSocket>();

	constructor(options: DtfSocketPoolOptions) {
		this.options = options;
		this.maxChannelsPerSocket = options.maxChannelsPerSocket;
		this.maxTotalChannels = options.maxTotalChannels;
		this.onLimitReached = options.onLimitReached;
	}

	subscribe(hash: string): boolean {
		if (this.hashToSocket.has(hash)) return true;
		if (this.hashToSocket.size >= this.maxTotalChannels) {
			this.onLimitReached?.();
			return false;
		}
		let target = this.sockets.find((s) => s.size < this.maxChannelsPerSocket);
		if (!target) {
			target = new DtfSocket(this.options);
			this.sockets.push(target);
		}
		this.hashToSocket.set(hash, target);
		target.add(hash);
		return true;
	}

	unsubscribe(hash: string): void {
		const socket = this.hashToSocket.get(hash);
		if (!socket) return;
		this.hashToSocket.delete(hash);
		socket.remove(hash);
		if (socket.size === 0) {
			const idx = this.sockets.indexOf(socket);
			if (idx !== -1) this.sockets.splice(idx, 1);
			socket.close();
		}
	}

	stats(): { sockets: number; readySockets: number; channels: number } {
		let readySockets = 0;
		for (const s of this.sockets) if (s.isReady) readySockets++;
		return { sockets: this.sockets.length, readySockets, channels: this.hashToSocket.size };
	}

	close(): void {
		for (const s of this.sockets) s.close();
		this.sockets.length = 0;
		this.hashToSocket.clear();
	}
}
