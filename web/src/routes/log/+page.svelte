<script lang="ts">
	import { untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { api, type LogRow } from '#lib/api.ts';
	import ErrorBanner from '#lib/components/ErrorBanner.svelte';
	import type { PageProps } from './$types';

	const PAGE = 100;
	let { data }: PageProps = $props();
	let filter = $state(untrack(() => ({ ...data.filter })));
	// Back/Forward changes the URL-backed filter without remounting the page.
	$effect.pre(() => {
		filter = { ...data.filter };
	});
	let loading = $state(false);
	let error: string | null = $state(null);
	// Older pages, tied to the first page they continue. A new first page (filters
	// changed) makes them stale, so they drop out without an effect.
	type Older = { base: LogRow[]; rows: LogRow[]; more: boolean };
	let older = $state.raw<Older | null>(null);
	let current = $derived(older?.base === data.rows ? older : null);
	let rows = $derived(current ? [...data.rows, ...current.rows] : data.rows);
	let more = $derived(current ? current.more : data.rows.length === PAGE);

	function apply(e?: SubmitEvent) {
		e?.preventDefault();
		const params = new URLSearchParams();
		for (const [k, v] of Object.entries(filter)) if (v) params.set(k, v);
		goto(`/log?${params}`);
	}

	async function loadOlder() {
		if (loading) return;
		loading = true;
		error = null;
		try {
			const base = data.rows;
			const next = await api.log({ ...data.filter, before: rows.at(-1)?.id });
			older = { base, rows: [...(current?.rows ?? []), ...next], more: next.length === PAGE };
		} catch (e) {
			error = (e as Error).message;
		} finally {
			loading = false;
		}
	}

	const time = (ms: number) =>
		new Date(ms).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' });
	const what = (r: LogRow) => r.operation ?? r.path;
	const badge: Record<string, string> = {
		allow: 'bg-teal-100 text-teal-800 dark:bg-teal-900 dark:text-teal-200',
		deny: 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200',
		error: 'bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-200'
	};
	const input = 'rounded-md border-slate-300 text-sm dark:border-slate-700 dark:bg-slate-800';
</script>

<h1 class="text-2xl font-semibold">Request log</h1>
<p class="mt-1 text-sm text-slate-600 dark:text-slate-400">
	Every agent request, newest first. Metadata only: no bodies or tokens. Kept for the configured
	retention (90 days by default).
</p>

<form onsubmit={apply} class="mt-4 flex flex-wrap gap-2">
	<select bind:value={filter.environment} onchange={() => apply()} class={input}>
		<option value="">All environments</option>
		{#each data.environments as env (env.id)}<option>{env.name}</option>{/each}
	</select>
	<select bind:value={filter.decision} onchange={() => apply()} class={input}>
		<option value="">Any decision</option>
		<option value="allow">allowed</option>
		<option value="deny">denied</option>
		<option value="error">errors</option>
	</select>
	<select bind:value={filter.kind} onchange={() => apply()} class={input}>
		<option value="">REST, GraphQL and git</option>
		<option value="rest">REST</option>
		<option value="graphql">GraphQL</option>
		<option value="git">git</option>
	</select>
	<input bind:value={filter.q} type="search" placeholder="Path, repo, rule or mutation" class="{input} w-72" />
	<button class="rounded-md border border-slate-300 px-3 text-sm dark:border-slate-700">Search</button>
</form>

<div class="mt-4 overflow-x-auto rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
	{#if rows.length === 0}
		<p class="px-4 py-6 text-sm text-slate-500">No requests match.</p>
	{:else}
		<table class="w-full text-left text-sm">
			<thead class="bg-slate-50 text-xs uppercase text-slate-500 dark:bg-slate-800/50">
				<tr>
					<th class="px-3 py-2">Time</th>
					<th class="px-3 py-2">Environment</th>
					<th class="px-3 py-2">Request</th>
					<th class="px-3 py-2">Repo</th>
					<th class="px-3 py-2">Result</th>
					<th class="px-3 py-2 text-right">ms</th>
				</tr>
			</thead>
			<tbody class="divide-y divide-slate-100 dark:divide-slate-800">
				{#each rows as r (r.id)}
					<tr class="align-top">
						<td class="whitespace-nowrap px-3 py-1.5 text-slate-500">{time(r.ts)}</td>
						<td class="px-3 py-1.5">
							{r.environment ?? '—'}
							{#if r.key_prefix}<div class="font-mono text-xs text-slate-400">{r.key_prefix}</div>{/if}
						</td>
						<td class="px-3 py-1.5 font-mono text-xs">
							<span class="text-slate-500">{r.kind} {r.method}</span>
							<div class="break-all">{what(r)}</div>
						</td>
						<td class="px-3 py-1.5">{r.repo ?? '—'}</td>
						<td class="px-3 py-1.5">
							<span class="rounded px-1.5 py-0.5 text-xs {badge[r.decision]}">{r.status}</span>
							{#if r.rule}<div class="font-mono text-xs text-slate-500">{r.rule}</div>{/if}
						</td>
						<td class="px-3 py-1.5 text-right tabular-nums">{r.latency_ms}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	{/if}
</div>
{#if more && rows.length > 0}
	<button onclick={loadOlder} disabled={loading} class="mt-3 text-sm text-teal-700 hover:underline disabled:opacity-50 dark:text-teal-400">{loading ? 'Loading…' : 'Load older'}</button>
{/if}
<ErrorBanner message={error} />
