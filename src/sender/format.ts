export interface DtfNotificationEvent {
	type: number;
	text: string;
	entryId?: number;
	commentId?: number;
}

export interface PushPayload {
	title: string;
	body: string;
	url: string;
}

function positiveInt(value: unknown): number | undefined {
	const num = typeof value === 'number' ? value : typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : NaN;
	return Number.isSafeInteger(num) && num > 0 ? num : undefined;
}

function cleanText(value: unknown): string {
	return typeof value === 'string' ? value.replace(/\s+/g, ' ').trim() : '';
}

function textFromParts(raw: Record<string, unknown>): string {
	const parts = raw.textParts;
	if (!parts || typeof parts !== 'object' || Array.isArray(parts)) return '';
	const p = parts as Record<string, unknown>;
	const subsite = cleanText(p.subsite && typeof p.subsite === 'object' ? (p.subsite as Record<string, unknown>).name : undefined);
	const title = cleanText(p.title);
	return subsite && title ? `${subsite}: ${title}` : title;
}

const MAX_BODY_CHARS = 300;

function truncate(text: string): string {
	// Режем по code points, чтобы не рвать суррогатные пары эмодзи
	const chars = [...text];
	return chars.length > MAX_BODY_CHARS ? `${chars.slice(0, MAX_BODY_CHARS - 1).join('').trimEnd()}…` : text;
}

/** Разбор события личного канала `mobile:{userHash}`. Событие без текста (служебное) пушем не считаем */
export function parseDtfNotification(raw: Record<string, unknown>): DtfNotificationEvent | null {
	const type = positiveInt(raw.type);
	if (!type) return null;

	const text = cleanText(raw.text) || textFromParts(raw);
	if (!text) return null;

	const inner =
		raw.data && typeof raw.data === 'object' && !Array.isArray(raw.data)
			? (raw.data as Record<string, unknown>)
			: undefined;

	const entryId = positiveInt(inner?.entryId);
	const commentId = positiveInt(inner?.commentId);

	return {
		type,
		text: truncate(text),
		...(entryId !== undefined && { entryId }),
		...(commentId !== undefined && { commentId })
	};
}

/** Путь reDTF, который понимает клиент при открытии уведомления */
export function buildNotificationUrl(event: DtfNotificationEvent): string {
	if (event.entryId && event.commentId) return `/post/${event.entryId}?comment=${event.commentId}`;
	if (event.entryId) return `/post/${event.entryId}`;
	return '/notifications';
}

/**
 * Сборка уведомления из пачки событий за окно схлопывания.
 * `tag` не ставим (как и сам DTF), чтобы Android не перетирал непрочитанные ответы в одном посте.
 */
export function buildFcmPayload(events: DtfNotificationEvent[]): PushPayload | null {
	if (events.length === 0) return null;

	const last = events[events.length - 1];
	const lastUrl = buildNotificationUrl(last);

	if (events.length === 1) {
		return { title: 'DTF', body: last.text, url: lastUrl };
	}

	const sameTarget = last.entryId !== undefined && events.every((ev) => buildNotificationUrl(ev) === lastUrl);
	const extra = events.length - 1;
	if (sameTarget) {
		return { title: 'DTF', body: `${last.text} (+${extra})`, url: lastUrl };
	}

	return { title: 'DTF', body: `${last.text} (и ещё ${extra})`, url: '/notifications' };
}

const MAX_BURST_EVENTS = 20;

/** Склеивает всплеск событий на один userHash за короткое окно (по умолчанию 2 с) */
export class BurstCoalescer {
	private readonly delayMs: number;
	private readonly onFlush: (userHash: string, events: DtfNotificationEvent[]) => void;
	private readonly buckets = new Map<string, { events: DtfNotificationEvent[]; timer: ReturnType<typeof setTimeout> }>();

	constructor(delayMs: number, onFlush: (userHash: string, events: DtfNotificationEvent[]) => void) {
		this.delayMs = delayMs;
		this.onFlush = onFlush;
	}

	push(userHash: string, event: DtfNotificationEvent): void {
		let bucket = this.buckets.get(userHash);
		if (!bucket) {
			const timer = setTimeout(() => this.flush(userHash), this.delayMs);
			bucket = { events: [], timer };
			this.buckets.set(userHash, bucket);
		}
		bucket.events.push(event);
		if (bucket.events.length >= MAX_BURST_EVENTS) {
			this.flush(userHash);
		}
	}

	flush(userHash: string): void {
		const events = this.take(userHash);
		if (events) this.onFlush(userHash, events);
	}

	flushAll(): void {
		for (const userHash of [...this.buckets.keys()]) {
			this.flush(userHash);
		}
	}

	drop(userHash: string): void {
		this.take(userHash);
	}

	clear(): void {
		for (const bucket of this.buckets.values()) clearTimeout(bucket.timer);
		this.buckets.clear();
	}

	private take(userHash: string): DtfNotificationEvent[] | null {
		const bucket = this.buckets.get(userHash);
		if (!bucket) return null;
		clearTimeout(bucket.timer);
		this.buckets.delete(userHash);
		return bucket.events;
	}
}
