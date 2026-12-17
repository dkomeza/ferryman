import { api } from '#lib/api.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, url }) => {
	const days = Number(url.searchParams.get('days')) || 30;
	const environment = url.searchParams.get('environment') ?? '';
	const [stats, environments, rateLimits] = await Promise.all([
		api.stats(days, environment, fetch),
		api.environments(fetch),
		api.rateLimits(fetch)
	]);
	return { days, environment, stats, environments, rateLimits };
};
