import { api } from '#lib/api.ts';
import type { PageLoad } from './$types';

// Filters live in the URL so a filtered view can be linked and reloaded.
export const load: PageLoad = async ({ fetch, url }) => {
	const filter = {
		environment: url.searchParams.get('environment') ?? '',
		decision: url.searchParams.get('decision') ?? '',
		kind: url.searchParams.get('kind') ?? '',
		q: url.searchParams.get('q') ?? ''
	};
	const [rows, environments] = await Promise.all([
		api.log(filter, fetch),
		api.environments(fetch)
	]);
	return { filter, rows, environments };
};
