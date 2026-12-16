<script lang="ts">
	import { formatTime } from '#lib/api.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
</script>

<h1 class="text-2xl font-semibold">Identities</h1>
<p class="mt-1 text-sm text-slate-600 dark:text-slate-400">
	GitHub Apps Ferryman acts as. Each environment uses one, and GitHub shows it as the author.
</p>

{#if data.identities.length === 0}
	<p class="mt-6 rounded-lg border border-dashed border-slate-300 p-6 text-sm text-slate-500 dark:border-slate-700">
		No identities yet. Registering a GitHub App from the dashboard is coming soon.
	</p>
{/if}

{#each data.identities as id (id.id)}
	<section class="mt-6 rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
		<div class="flex items-baseline justify-between">
			<h2 class="font-medium">
				{id.name} <span class="font-normal text-slate-500">{id.slug}[bot]</span>
			</h2>
			<span class="text-xs text-slate-500">App ID {id.app_id} · added {formatTime(id.created_at)}</span>
		</div>
		<p class="mt-1 text-sm">
			Private key:
			{#if id.private_key_set}
				<span class="text-teal-700 dark:text-teal-400">set</span>
			{:else}
				<span class="text-red-700 dark:text-red-400">missing</span>
			{/if}
			<a class="ml-3 text-teal-700 hover:underline dark:text-teal-400" href="https://github.com/apps/{id.slug}/installations/new" target="_blank" rel="noreferrer">Install on another account</a>
		</p>
		<h3 class="mt-4 text-xs font-medium uppercase text-slate-500">Installations</h3>
		{#if id.installations.length === 0}
			<p class="mt-1 text-sm text-slate-500">Not installed anywhere yet.</p>
		{:else}
			<ul class="mt-1 divide-y divide-slate-100 text-sm dark:divide-slate-800">
				{#each id.installations as inst (inst.installation_id)}
					<li class="flex justify-between py-1.5">
						<span>{inst.account_login} <span class="text-slate-500">({inst.account_type})</span></span>
						<span class="text-slate-500">
							{inst.repository_selection === 'all' ? 'all repos' : 'selected repos'}{inst.suspended ? ' · suspended' : ''}
						</span>
					</li>
				{/each}
			</ul>
		{/if}
	</section>
{/each}
