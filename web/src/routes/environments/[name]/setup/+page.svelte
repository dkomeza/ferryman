<script lang="ts">
	import CopyBlock from '#lib/components/CopyBlock.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const env = $derived(data.environment);
	const host = $derived(data.settings.agent_host);
	const now = Date.now() / 1000;
	const activeKeys = $derived(
		data.keys.filter((k) => !k.revoked_at && (!k.expires_at || k.expires_at > now))
	);

	// DESIGN §8: pushes and `gh` go through Ferryman; reads only when the environment routes them.
	const script = $derived(
		[
			`git config --global url."https://${host}/".pushInsteadOf "https://github.com/"`,
			...(env.route_reads
				? [`git config --global url."https://${host}/".insteadOf "https://github.com/"`]
				: []),
			`echo 'export GH_HOST=${host} GH_ENTERPRISE_TOKEN=unused' >> ~/.bashrc`
		].join('\n')
	);

	const card = 'mt-6 rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900';
</script>

<a href="/environments/{env.name}" class="text-sm text-slate-500 hover:underline">← {env.name}</a>
<h1 class="mt-2 text-2xl font-semibold">Set up {env.name}</h1>
<p class="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
	Paste these into the Claude Code cloud environment that should use this policy.
	{#if env.route_reads}
		Clones, fetches, pushes and <code>gh</code> all go through Ferryman.
	{:else}
		Pushes and <code>gh</code> go through Ferryman. Clones and fetches stay on the platform's own path.
	{/if}
</p>

<section class={card}>
	<h2 class="font-medium">1. Network secret</h2>
	<p class="mt-1 text-sm text-slate-500">
		Add a secret for the agent host, with one of this environment's keys as the bearer token.
		{#if activeKeys.length === 0}
			<span class="text-amber-700 dark:text-amber-400">
				This environment has no active keys yet. <a href="/environments/{env.name}" class="underline">Create one</a> first.
			</span>
		{:else}
			Active keys: {activeKeys.map((k) => `${k.prefix}${k.label ? ` (${k.label})` : ''}`).join(', ')}. Ferryman
			only shows a key once, when it's created.
		{/if}
	</p>
	<CopyBlock label="Host" text={host} />
	<CopyBlock label="Header" text="Authorization: Bearer <key>" />
</section>

<section class={card}>
	<h2 class="font-medium">2. Allowed host</h2>
	<p class="mt-1 text-sm text-slate-500">Add the agent host to the environment's network allowlist.</p>
	<CopyBlock label="Allowed host" text={host} />
</section>

<section class={card}>
	<h2 class="font-medium">3. Setup script</h2>
	<p class="mt-1 text-sm text-slate-500">
		Add to the environment's setup script. Reads routing follows the
		<a href="/environments/{env.name}" class="underline">environment's policy</a>
		(currently {env.route_reads ? 'on' : 'off'}); come back here if you change it.
	</p>
	<CopyBlock label="Setup script" text={script} />
</section>
