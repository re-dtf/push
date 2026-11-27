import { readdirSync, readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import type { RegistryDatabase, RegistryQueryResult, RegistryStatement } from './api.ts';

const MIGRATIONS_DIR = new URL('../../migrations/', import.meta.url);
const MIGRATION_SQL = readdirSync(MIGRATIONS_DIR)
	.filter((name) => name.endsWith('.sql'))
	.sort()
	.map((name) => readFileSync(new URL(name, MIGRATIONS_DIR), 'utf8'))
	.join('\n');
const D1_MAX_BIND_PARAMS = 100;

export function createSqliteD1(): RegistryDatabase & { rawDb: DatabaseSync } {
	const db = new DatabaseSync(':memory:');
	db.exec(MIGRATION_SQL);
	const metaMap = new WeakMap<RegistryStatement, { sql: string; params: unknown[] }>();

	const checkParams = (params: unknown[]) => {
		if (params.length > D1_MAX_BIND_PARAMS) {
			throw new Error(`D1_ERROR: too many SQL variables (${params.length} > ${D1_MAX_BIND_PARAMS})`);
		}
	};

	const execStatement = <T>(sql: string, params: unknown[]): RegistryQueryResult<T> => {
		checkParams(params);
		const stmt = db.prepare(sql);
		if (/^\s*SELECT\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
			const results = stmt.all(...(params as never[])) as T[];
			return { results };
		}
		const info = stmt.run(...(params as never[]));
		return { results: [], meta: { changes: Number(info.changes) } };
	};

	return {
		rawDb: db,
		prepare(sql: string): RegistryStatement {
			const make = (params: unknown[]): RegistryStatement => {
				const stmt: RegistryStatement = {
					bind(...values: unknown[]) {
						return make(values);
					},
					async first<T>() {
						checkParams(params);
						const row = db.prepare(sql).get(...(params as never[])) as T | undefined;
						return row ?? null;
					},
					async all<T>() {
						return execStatement<T>(sql, params);
					},
					async run() {
						const res = execStatement(sql, params);
						return { meta: res.meta };
					}
				};
				metaMap.set(stmt, { sql, params });
				return stmt;
			};
			return make([]);
		},
		async batch<T>(statements: RegistryStatement[]): Promise<RegistryQueryResult<T>[]> {
			db.exec('BEGIN');
			try {
				const out: RegistryQueryResult<T>[] = [];
				for (const s of statements) {
					const meta = metaMap.get(s);
					if (!meta) throw new Error('Unknown statement');
					out.push(execStatement<T>(meta.sql, meta.params));
				}
				db.exec('COMMIT');
				return out;
			} catch (err) {
				db.exec('ROLLBACK');
				throw err;
			}
		}
	};
}
