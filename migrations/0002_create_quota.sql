-- Суточный счётчик новых записей с одного клиента (защита слотов каналов от флуда настоящими токенами).
-- key — HMAC-SHA256 от номера суток и ключа лимита (IP или префикс IPv6), сам адрес не хранится.
-- day — номер суток UTC: cron удаляет прошедшие сутки.
CREATE TABLE IF NOT EXISTS create_quota (
	key TEXT PRIMARY KEY,
	day INTEGER NOT NULL,
	count INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_create_quota_day ON create_quota(day);
