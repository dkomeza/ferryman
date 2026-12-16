<script lang="ts">
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import ErrorBanner from '#lib/components/ErrorBanner.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	let name = $state('');
	let description = $state('');
	let error: string | null = $state(null);
	let busy = $state(false);

	async function create(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		error = null;
		try {
			const env = await api.createEnvironment(name.trim(), description.trim());
			await goto(`/environments/${encodeURIComponent(env.name)}`);
		} catch (err) {
			error = (err as Error).message;
		} finally {
			busy = false;
		}
	}
</script>

<h1 class="text-2xl font-semibold">Environments</h1>
<p class="mt-1 text-sm text-slate-600 dark:text-slate-400">
	Each environment is one caller, usually one Claude Code cloud environment, with its own keys and
	access rules.
</p>

<div class="mt-6 overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
	{#if data.environments.length === 0}
		<p class="px-4 py-6 text-sm text-slate-500">No environments yet. Create one below.</p>
	{:else}
		<table class="w-full text-left text-sm">
			<thead class="bg-slate-50 text-xs uppercase text-slate-500 dark:bg-slate-800/50">
				<tr>
					<th class="px-4 py-2">Name</th>
					<th class="px-4 py-2">Preset</th>
					<th class="px-4 py-2">Identity</th>
					<th class="px-4 py-2">Repos</th>
					<th class="px-4 py-2">Active keys</th>
				</tr>
			</thead>
			<tbody class="divide-y divide-slate-100 dark:divide-slate-800">
				{#each data.environments as env (env.id)}
					<tr class="hover:bg-slate-50 dark:hover:bg-slate-800/50">
						<td class="px-4 py-2">
							<a class="font-medium text-teal-700 hover:underline dark:text-teal-400" href="/environments/{encodeURIComponent(env.name)}">{env.name}</a>
							{#if env.frozen}
								<span class="ml-2 rounded bg-sky-100 px-1.5 py-0.5 text-xs text-sky-800 dark:bg-sky-900 dark:text-sky-200">frozen</span>
							{/if}
							{#if env.description}
								<div class="text-xs text-slate-500">{env.description}</div>
							{/if}
						</td>
						<td class="px-4 py-2">{env.preset}</td>
						<td class="px-4 py-2">{env.identity ?? '—'}</td>
						<td class="px-4 py-2">{env.repos}</td>
						<td class="px-4 py-2">{env.active_keys}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	{/if}
</div>

<form onsubmit={create} class="mt-8 max-w-xl rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
	<h2 class="font-medium">New environment</h2>
	<label class="mt-3 block text-sm">
		Name
		<input
			bind:value={name}
			required
			maxlength="64"
			pattern="[A-Za-z0-9_\-]+"
			placeholder="bldc-dev"
			class="mt-1 block w-full rounded-md border-slate-300 text-sm dark:border-slate-700 dark:bg-slate-800"
		/>
	</label>
	<label class="mt-3 block text-sm">
		Description <span class="text-slate-500">(optional)</span>
		<input
			bind:value={description}
			maxlength="500"
			class="mt-1 block w-full rounded-md border-slate-300 text-sm dark:border-slate-700 dark:bg-slate-800"
		/>
	</label>
	<p class="mt-2 text-xs text-slate-500">New environments start read-only, with no repos.</p>
	<button
		disabled={busy}
		class="mt-4 rounded-md bg-teal-700 px-3 py-1.5 text-sm font-medium text-white hover:bg-teal-800 disabled:opacity-50"
		>Create</button
	>
	<ErrorBanner message={error} />
</form>
