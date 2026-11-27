-- Реестр устройств для push-уведомлений нативного приложения reDTF.
-- Удаление мягкое (deleted = timestamp в мс), чтобы отправитель узнал о нём через GET /v1/changes.
-- types — опциональный JSON-массив числовых типов уведомлений DTF (NULL = пушить всё).
CREATE TABLE IF NOT EXISTS devices (
	id TEXT PRIMARY KEY,
	user_hash TEXT NOT NULL,
	token TEXT NOT NULL UNIQUE,
	platform TEXT NOT NULL,
	types TEXT,
	secret_hash TEXT NOT NULL,
	created INTEGER NOT NULL,
	updated INTEGER NOT NULL,
	deleted INTEGER
);

CREATE INDEX IF NOT EXISTS idx_devices_active_user ON devices(user_hash, updated DESC, id DESC) WHERE deleted IS NULL;
CREATE INDEX IF NOT EXISTS idx_devices_updated ON devices(updated, id);
CREATE INDEX IF NOT EXISTS idx_devices_deleted ON devices(deleted) WHERE deleted IS NOT NULL;
