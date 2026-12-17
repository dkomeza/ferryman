<script lang="ts">
	import { goto } from '$app/navigation';
	import StackedBars from '#lib/charts/StackedBars.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const RANGES = [
		[7, '7 days'],
		[30, '30 days'],
		[90, '90 days'],
		[365, '1 year']
	] as const;

	function go(days: number, environment: string) {
		const p = new URLSearchParams({ days: String(days) });
		if (environment) p.set('environment', environment);
		goto(`/?${p}`);
	}

	// One bar per day of the range, zero-filled, UTC like the server.
	let bars = $derived.by(() => {
		const byDay = new Map(data.stats.daily.map((d) => [d.day, d]));
		const out = [];
		for (let i = data.days - 1; i >= 0; i--) {
			const day = new Date(Date.now() - i * 86_400_000).toISOString().slice(0, 10);
			const d = byDay.get(day);
			const allowed = d ? d.requests - d.denied - d.errors : 0;
			out.push({ label: day, values: [allowed, d?.denied ?? 0, d?.errors ?? 0] });
		}
		return out;
	});
	let totals = $derived(
		data.stats.daily.reduce(
			(t, d) => ({
				requests: t.requests + d.requests,
				denied: t.denied + d.denied,
				errors: t.errors + d.errors,
				pushes: t.pushes + d.pushes
			}),
			{ requests: 0, denied: 0, errors: 0, pushes: 0 }
		)
	);
	let maxEnv = $derived(Math.max(1, ...data.stats.by_environment.map((e) => e.requests)));
	const pct = (n: number, of: number) => (of ? `${((100 * n) / of).toFixed(1)}%` : '—');
	const ms = (v: number | null) => (v === null ? '—' : `${v} ms`);
	// Below this share left, the bar turns to the warning color.
	const LOW = 0.1;
	const card = 'rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900';
</script>

<div class="flex flex-wrap items-center gap-3">
	<h1 class="mr-auto text-2xl font-semibold">Overview</h1>
	<select
		value={data.environment}
		onchange={(e) => go(data.days, e.currentTarget.value)}
		class="rounded-md border-slate-300 text-sm dark:border-slate-700 dark:bg-slate-800"
	>
		<option value="">All environments</option>
		{#each data.environments as env (env.id)}<option>{env.name}</option>{/each}
	</select>
	<div class="flex rounded-md border border-slate-300 text-sm dark:border-slate-700">
		{#each RANGES as [d, label] (d)}
			<button
				onclick={() => go(d, data.environment)}
				class={['px-3 py-1.5', d === data.days ? 'bg-slate-100 font-medium dark:bg-slate-800' : 'text-slate-500']}
				aria-pressed={d === data.days}>{label}</button
			>
		{/each}
	</div>
</div>

<div class="mt-6 grid grid-cols-2 gap-4 sm:grid-cols-5">
	{#each [['Requests', totals.requests.toLocaleString()], ['Denied', pct(totals.denied, totals.requests)], ['Errors', pct(totals.errors, totals.requests)], ['Pushes', totals.pushes.toLocaleString()], ['Latency p50 / p95', `${ms(data.stats.latency_p50)} / ${ms(data.stats.latency_p95)}`]] as [label, value] (label)}
		<div class={card}>
			<div class="text-xs text-slate-500">{label}</div>
			<div class="mt-1 text-xl font-semibold tabular-nums">{value}</div>
		</div>
	{/each}
</div>

<section class="mt-6 {card}">
	<h2 class="mb-3 font-medium">Requests per day</h2>
	{#if totals.requests === 0}
		<p class="py-8 text-center text-sm text-slate-500">No requests in this range yet.</p>
	{:else}
		<StackedBars
			series={[
				{ name: 'Allowed', color: '--series-1' },
				{ name: 'Denied', color: '--series-2' },
				{ name: 'Errors', color: '--series-3' }
			]}
			{bars}
		/>
		<details class="mt-2 text-sm">
			<summary class="cursor-pointer text-slate-500">Show as table</summary>
			<table class="mt-2 w-full text-left tabular-nums">
				<thead class="text-xs text-slate-500"><tr><th>Day</th><th>Requests</th><th>Denied</th><th>Errors</th><th>Pushes</th></tr></thead>
				<tbody>
					{#each data.stats.daily as d (d.day)}
						<tr><td>{d.day}</td><td>{d.requests}</td><td>{d.denied}</td><td>{d.errors}</td><td>{d.pushes}</td></tr>
					{/each}
				</tbody>
			</table>
		</details>
	{/if}
	{#if data.stats.from_rollups}
		<p class="mt-2 text-xs text-slate-500">
			Older days come from daily rollups. Breakdowns and latency cover the raw-log window only.
		</p>
	{/if}
</section>

<div class="mt-6 grid gap-6 md:grid-cols-2">
	<section class={card}>
		<h2 class="font-medium">By environment</h2>
		{#if data.stats.by_environment.length === 0}
			<p class="mt-2 text-sm text-slate-500">No traffic.</p>
		{/if}
		<ul class="mt-3 space-y-2 text-sm">
			{#each data.stats.by_environment as e (e.environment)}
				<li>
					<div class="flex justify-between">
						<a href="/log?environment={encodeURIComponent(e.environment)}" class="hover:underline">{e.environment}</a>
						<span class="tabular-nums text-slate-500">{e.requests.toLocaleString()} · {e.denied} denied</span>
					</div>
					<div class="viz mt-1 h-2 rounded-sm bg-slate-100 dark:bg-slate-800">
						<div class="h-2 rounded-sm" style="width: {(100 * e.requests) / maxEnv}%; background: var(--series-1)"></div>
					</div>
				</li>
			{/each}
		</ul>
	</section>
	<section class={card}>
		<h2 class="font-medium">Top denied rules</h2>
		{#if data.stats.top_denied.length === 0}
			<p class="mt-2 text-sm text-slate-500">Nothing denied.</p>
		{:else}
			<table class="mt-3 w-full text-sm">
				<tbody class="divide-y divide-slate-100 dark:divide-slate-800">
					{#each data.stats.top_denied as r (r.rule)}
						<tr>
							<td class="py-1.5"><a href="/log?decision=deny&q={encodeURIComponent(r.rule)}" class="font-mono text-xs hover:underline">{r.rule}</a></td>
							<td class="py-1.5 text-right tabular-nums">{r.count}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		{/if}
	</section>
</div>

<section class="mt-6 {card}">
	<h2 class="font-medium">GitHub rate limits</h2>
	<p class="mt-1 text-xs text-slate-500">
		Per installation, from GitHub's latest response to a proxied request. Not affected by the
		filters above.
	</p>
	{#if data.rateLimits.length === 0}
		<p class="mt-3 text-sm text-slate-500">
			No installations yet. <a href="/identities" class="underline">Add an identity</a>.
		</p>
	{/if}
	<ul class="mt-3 grid gap-4 md:grid-cols-2">
		{#each data.rateLimits as inst (inst.installation_id)}
			<li>
				<div class="flex items-baseline justify-between gap-2 text-sm">
					<span class="font-medium">{inst.account_login}</span>
					<span class="text-xs text-slate-500">
						{inst.identity}{inst.suspended ? ' · suspended' : ''}
					</span>
				</div>
				{#if inst.resources.length === 0}
					<p class="mt-1 text-xs text-slate-500">No requests since Ferryman started.</p>
				{/if}
				{#each inst.resources as r (r.resource)}
					{@const left = r.limit ? r.remaining / r.limit : 0}
					<div class="mt-2 text-xs">
						<div class="flex justify-between">
							<span class="font-mono">{r.resource}</span>
							<span
								class="tabular-nums text-slate-500"
								title="Seen {new Date(r.observed_at).toLocaleString()}"
							>
								{r.remaining.toLocaleString()} / {r.limit.toLocaleString()} left · resets {new Date(r.reset * 1000).toLocaleTimeString([], { timeStyle: 'short' })}
							</span>
						</div>
						<div
							class="viz mt-1 h-2 rounded-sm bg-slate-100 dark:bg-slate-800"
							role="meter"
							aria-label="{inst.account_login} {r.resource} remaining"
							aria-valuemin={0}
							aria-valuemax={r.limit}
							aria-valuenow={r.remaining}
						>
							<div
								class="h-2 rounded-sm"
								style="width: {100 * left}%; background: var({left < LOW ? '--series-2' : '--series-1'})"
							></div>
						</div>
					</div>
				{/each}
			</li>
		{/each}
	</ul>
</section>
