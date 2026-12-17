import { redirect } from '@sveltejs/kit';
import { api } from '#lib/api.ts';
import type { LayoutLoad } from './$types';

// The dashboard is a client-only SPA served from the binary (DESIGN.md §3).
export const ssr = false;
export const prerender = false;

export const load: LayoutLoad = async ({ fetch, url }) => {
	const session = await api.session(fetch);
	if (!session && url.pathname !== '/login') redirect(307, '/login');
	if (session && url.pathname === '/login') redirect(307, '/');
	return { session };
};
