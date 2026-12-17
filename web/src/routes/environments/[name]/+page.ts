import { error } from '@sveltejs/kit';
import { api, ApiError } from '#lib/api.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, params }) => {
	try {
		const [environment, keys, identities] = await Promise.all([
			api.environment(params.name, fetch),
			api.keys(params.name, fetch),
			api.identities(fetch)
		]);
		return { environment, keys, identities };
	} catch (e) {
		if (e instanceof ApiError && e.status === 404) error(404, 'No such environment');
		throw e;
	}
};
