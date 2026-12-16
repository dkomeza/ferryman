import tailwindcss from '@tailwindcss/vite';
import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

export default defineConfig({
	plugins: [
		tailwindcss(),
		sveltekit({
			compilerOptions: {
				// Force runes mode for the project, except for libraries. Can be removed in svelte 6.
				runes: ({ filename }) =>
					filename.split(/[/\\]/).includes('node_modules') ? undefined : true
			},
			// Single-page app: every unknown path gets index.html; the Rust server does the same.
			adapter: adapter({ fallback: 'index.html', strict: true }),
			// SvelteKit adds hashes for its inline bootstrap script to this policy.
			csp: {
				mode: 'hash',
				directives: {
					'default-src': ['self'],
					'script-src': ['self'],
					'style-src': ['self', 'unsafe-inline'],
					'img-src': ['self', 'data:', 'https://avatars.githubusercontent.com'],
					'connect-src': ['self'],
					'object-src': ['none'],
					'base-uri': ['none'],
					'form-action': ['self', 'https://github.com']
				}
			}
		})
	],
	server: {
		// `npm run dev` talks to a local `ferryman serve` for the JSON API and GitHub login.
		// Ferryman routes by Host, so send its dashboard host rather than Vite's.
		proxy: Object.fromEntries(
			['/ui-api', '/auth'].map((path) => [
				path,
				{
					target: process.env.FERRYMAN_URL ?? 'http://127.0.0.1:8080',
					headers: { host: process.env.FERRYMAN_DASHBOARD_HOST ?? 'localhost' }
				}
			])
		)
	}
});
