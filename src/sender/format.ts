export interface DtfNotificationEvent {
	type: number;
	text: string;
	/** `data.id` события: id уведомления DTF. Уникальность у всех видов не проверена */
	id?: number;
	entryId?: number;
	commentId?: number;
}

export interface PushPayload {
	title: string;
	body: string;
	url: string;
	/** Без канала FCM берёт канал по умолчанию из манифеста приложения */
	channelId?: string;
	/** Новый пуш с тем же тегом заменяет показанный */
	tag?: string;
}

/**
 * Каналы Android по убыванию важности. Их создаёт приложение reDTF, id должны совпадать.
 * `dtf_notifications` — «Другое» и канал по умолчанию в манифесте: он есть и у установок без остальных каналов.
 */
const CHANNELS = ['dtf_replies', 'dtf_subscriptions', 'dtf_notifications', 'dtf_reactions'] as const;
type ChannelId = (typeof CHANNELS)[number];

/** Числовые `type` DTF. Вживую видели 4 и 16, остальные известны по бандлу dtf.ru; прочие идут в «Другое» */
const CHANNEL_BY_TYPE: Record<number, ChannelId> = {
	2: 'dtf_reactions',
	4: 'dtf_reactions',
	16: 'dtf_replies',
	32: 'dtf_replies',
	64: 'dtf_subscriptions'
};

const channelFor = (type: number): ChannelId => CHANNEL_BY_TYPE[type] ?? 'dtf_notifications';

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

	const id = positiveInt(inner?.id);
	const entryId = positiveInt(inner?.entryId);
	const commentId = positiveInt(inner?.commentId);

	return {
		type,
		text: truncate(text),
		...(id !== undefined && { id }),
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
 * Тег начинается с id уведомления DTF, а вид и сущность страхуют: пока не проверено, что id уникален,
 * по одному id новый ответ мог бы затереть соседний. Без id и сущности тега нет.
 */
function notificationTag(event: DtfNotificationEvent): string | undefined {
	const entity = event.commentId ?? event.entryId;
	if (event.id === undefined && entity === undefined) return undefined;
	return `n:${event.id ?? 0}:${event.type}:${entity ?? 0}`;
}

/**
 * Сборка уведомления из пачки событий за окно схлопывания. Заглавное событие — последнее из самых важных:
 * его текст, ссылка, канал и тег. Иначе реакция следом за ответом увела бы ответ в беззвучный канал.
 */
export function buildFcmPayload(events: DtfNotificationEvent[]): PushPayload | null {
	if (events.length === 0) return null;

	const rank = (event: DtfNotificationEvent) => CHANNELS.indexOf(channelFor(event.type));
	const head = events.reduce((best, event) => (rank(event) <= rank(best) ? event : best));
	const headUrl = buildNotificationUrl(head);
	const tag = notificationTag(head);
	const common = { title: 'DTF', channelId: channelFor(head.type), ...(tag !== undefined && { tag }) };

	if (events.length === 1) {
		return { ...common, body: head.text, url: headUrl };
	}

	const sameTarget = head.entryId !== undefined && events.every((ev) => buildNotificationUrl(ev) === headUrl);
	const extra = events.length - 1;
	if (sameTarget) {
		return { ...common, body: `${head.text} (+${extra})`, url: headUrl };
	}

	return { ...common, body: `${head.text} (и ещё ${extra})`, url: '/notifications' };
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
