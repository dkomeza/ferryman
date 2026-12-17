<script lang="ts">
	import './layout.css';
	import favicon from '#lib/assets/favicon.svg';
	import { page } from '$app/state';
	import { api } from '#lib/api.ts';
	import type { LayoutProps } from './$types';

	let { children, data }: LayoutProps = $props();

	async function logout() {
		await api.logout().catch(() => {});
		location.href = '/login';
	}

	const nav = [
		{ href: '/', label: 'Overview' },
		{ href: '/environments', label: 'Environments' },
		{ href: '/identities', label: 'Identities' },
		{ href: '/log', label: 'Log' }
	];

	function active(href: string) {
		const path = page.url.pathname;
		return href === '/' ? path === '/' : path === href || path.startsWith(href + '/');
	}
</script>

<svelte:head>
	<link rel="icon" href={favicon} />
	<title>Ferryman</title>
</svelte:head>

<div class="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
	{#if data.session}
	<header class="border-b border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
		<div class="mx-auto flex max-w-6xl items-center gap-8 px-6 py-3">
			<a href="/" class="flex items-center gap-2 font-semibold">
				<img src={favicon} alt="" class="h-6 w-6" />
				Ferryman
			</a>
			<nav class="flex gap-1 text-sm">
				{#each nav as item (item.href)}
					<a
						href={item.href}
						class={[
							'rounded-md px-3 py-1.5',
							active(item.href)
								? 'bg-slate-100 font-medium dark:bg-slate-800'
								: 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
						]}
						aria-current={active(item.href) ? 'page' : undefined}>{item.label}</a
					>
				{/each}
			</nav>
			{#if data.session}
				<div class="ml-auto flex items-center gap-3 text-sm">
					<img
						src="https://avatars.githubusercontent.com/u/{data.session.github_id}?s=48"
						alt=""
						class="h-6 w-6 rounded-full"
					/>
					<span>{data.session.login}</span>
					<button onclick={logout} class="text-slate-500 hover:text-slate-900 dark:hover:text-slate-100">Sign out</button>
				</div>
			{/if}
		</div>
	</header>
	{/if}
	<main class="mx-auto max-w-6xl px-6 py-8">
		{@render children()}
	</main>
</div>
