import { handleRegistryRequest, maintainDevices } from './api.ts';

export default {
	fetch: (request, env) => handleRegistryRequest(request, env),
	scheduled: (_controller, env, ctx) => {
		ctx.waitUntil(
			maintainDevices(env)
				.then(({ expired, purged }) => {
					console.log(JSON.stringify({ event: 'maintain_devices', expired, purged }));
				})
				.catch((err) => {
					console.error(JSON.stringify({ event: 'maintain_error', error: err instanceof Error ? err.name : 'unknown' }));
				})
		);
	}
} satisfies ExportedHandler<Env>;
