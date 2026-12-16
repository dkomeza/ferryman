<script lang="ts">
	import { goto, invalidateAll } from '$app/navigation';
	import { api, formatTime, type CreatedKey, type Key } from '#lib/api.ts';
	import ErrorBanner from '#lib/components/ErrorBanner.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	let env = $derived(data.environment);

	let error: string | null = $state(null);
	let description = $state('');
	let editing = $state(false);
	let label = $state('');
	let expiresInDays: number | null = $state(90);
	let created: CreatedKey | null = $state(null);
	let copied = $state(false);
	let busy = $state(false);

	const input = 'rounded-md border-slate-300 text-sm dark:border-slate-700 dark:bg-slate-800';
	const button = 'rounded-md px-3 py-1.5 text-sm font-medium disabled:opacity-50';
	const card = 'mt-6 rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900';

	// One action at a time, so a double click can't mint a key whose secret is never shown.
	async function run(f: () => Promise<unknown>) {
		if (busy) return;
		busy = true;
		error = null;
		try {
			await f();
			await invalidateAll();
		} catch (e) {
			error = (e as Error).message;
		} finally {
			busy = false;
		}
	}

	const saveDescription = () =>
		run(async () => {
			await api.updateEnvironment(env.name, { description });
			editing = false;
		});
	const toggleFrozen = () => run(() => api.updateEnvironment(env.name, { frozen: !env.frozen }));

	async function remove() {
		if (prompt(`Type ${env.name} to delete this environment, its keys and its rules.`) !== env.name) return;
		await run(async () => {
			await api.deleteEnvironment(env.name);
			await goto('/environments');
		});
	}

	function createKey(e: SubmitEvent) {
		e.preventDefault();
		return run(async () => {
			created = await api.createKey(env.name, label.trim(), expiresInDays || null);
			copied = false;
			label = '';
		});
	}

	async function copy() {
		if (!created) return;
		await navigator.clipboard.writeText(created.key);
		copied = true;
	}

	const revoke = (k: Key) => {
		if (!confirm(`Revoke key ${k.prefix}${k.label ? ` (${k.label})` : ''}? Agents using it stop working at once.`)) return;
		return run(() => api.revokeKey(env.name, k.id));
	};

	function status(k: Key): string {
		if (k.revoked_at !== null) return 'revoked';
		if (k.expires_at !== null && k.expires_at * 1000 <= Date.now()) return 'expired';
		return 'active';
	}

	const capabilities = ['read', 'issues', 'comments', 'pull_requests', 'reviews', 'approve', 'push'];
</script>

<a href="/environments" class="text-sm text-slate-500 hover:underline">← Environments</a>
<div class="mt-2 flex items-center gap-3">
	<h1 class="text-2xl font-semibold">{env.name}</h1>
	{#if env.frozen}
		<span class="rounded bg-sky-100 px-2 py-0.5 text-sm text-sky-800 dark:bg-sky-900 dark:text-sky-200">frozen</span>
	{/if}
</div>

{#if editing}
	<div class="mt-2 flex max-w-xl gap-2">
		<input bind:value={description} maxlength="500" class="{input} flex-1" />
		<button onclick={saveDescription} class="{button} bg-teal-700 text-white">Save</button>
		<button onclick={() => (editing = false)} class="{button} text-slate-600">Cancel</button>
	</div>
{:else}
	<p class="mt-1 text-sm text-slate-600 dark:text-slate-400">
		{env.description || 'No description.'}
		<button onclick={() => ((description = env.description), (editing = true))} class="ml-1 text-teal-700 hover:underline dark:text-teal-400">Edit</button>
	</p>
{/if}

<ErrorBanner message={error} />

<section class={card}>
	<h2 class="font-medium">Keys</h2>
	<p class="mt-1 text-sm text-slate-500">
		Agents send a key as <code>Authorization: Bearer &lt;key&gt;</code>. Use several to rotate without downtime.
	</p>

	{#if created}
		<div class="mt-4 rounded-md border border-amber-300 bg-amber-50 p-3 text-sm dark:border-amber-800 dark:bg-amber-950">
			<p class="font-medium">Copy this key now. Ferryman only keeps its hash, so it won't be shown again.</p>
			<div class="mt-2 flex gap-2">
				<code class="flex-1 break-all rounded bg-white px-2 py-1 dark:bg-slate-900">{created.key}</code>
				<button onclick={copy} class="{button} bg-amber-600 text-white">{copied ? 'Copied' : 'Copy'}</button>
				<button onclick={() => (created = null)} class="{button} text-slate-600">Done</button>
			</div>
		</div>
	{/if}

	{#if data.keys.length > 0}
		<table class="mt-4 w-full text-left text-sm">
			<thead class="text-xs uppercase text-slate-500">
				<tr>
					<th class="py-2">Prefix</th>
					<th>Label</th>
					<th>Status</th>
					<th>Created</th>
					<th>Expires</th>
					<th>Last used</th>
					<th></th>
				</tr>
			</thead>
			<tbody class="divide-y divide-slate-100 dark:divide-slate-800">
				{#each data.keys as k (k.id)}
					<tr class={status(k) === 'active' ? '' : 'text-slate-400'}>
						<td class="py-2 font-mono">{k.prefix}</td>
						<td>{k.label || '—'}</td>
						<td>{status(k)}</td>
						<td>{formatTime(k.created_at)}</td>
						<td>{formatTime(k.expires_at)}</td>
						<td>{formatTime(k.last_used_at)}</td>
						<td class="text-right">
							{#if status(k) === 'active'}
								<button onclick={() => revoke(k)} class="text-red-700 hover:underline dark:text-red-400">Revoke</button>
							{/if}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	{/if}

	<form onsubmit={createKey} class="mt-4 flex flex-wrap items-end gap-3">
		<label class="text-sm">
			Label
			<input bind:value={label} maxlength="100" placeholder="claude-cloud" class="{input} mt-1 block" />
		</label>
		<label class="text-sm">
			Expires in days <span class="text-slate-500">(empty = never)</span>
			<input type="number" bind:value={expiresInDays} min="1" max="3650" class="{input} mt-1 block w-32" />
		</label>
		<button disabled={busy} class="{button} bg-teal-700 text-white hover:bg-teal-800">Create key</button>
	</form>
</section>

<section class={card}>
	<h2 class="font-medium">Access</h2>
	<p class="mt-1 text-sm text-slate-500">Policy editing comes with the rules engine. Current settings:</p>
	<dl class="mt-3 grid grid-cols-[10rem_1fr] gap-y-2 text-sm">
		<dt class="text-slate-500">Preset</dt>
		<dd>{env.preset}</dd>
		<dt class="text-slate-500">Capabilities</dt>
		<dd class="flex flex-wrap gap-1">
			{#each capabilities as c (c)}
				<span class={['rounded px-1.5 py-0.5 text-xs', env.capabilities[c] ? 'bg-teal-100 text-teal-800 dark:bg-teal-900 dark:text-teal-200' : 'bg-slate-100 text-slate-400 line-through dark:bg-slate-800']}>{c}</span>
			{/each}
		</dd>
		<dt class="text-slate-500">Repos</dt>
		<dd>{env.repos.length ? env.repos.join(', ') : 'none'}</dd>
		<dt class="text-slate-500">Push branches</dt>
		<dd class="font-mono">{env.git_rules.branches.join(', ')}</dd>
		<dt class="text-slate-500">Route reads</dt>
		<dd>{env.route_reads ? 'yes' : 'no'}</dd>
	</dl>
</section>

<section class="{card} border-red-200 dark:border-red-900">
	<h2 class="font-medium">Danger zone</h2>
	<div class="mt-3 flex gap-3">
		<button onclick={toggleFrozen} class="{button} border border-slate-300 dark:border-slate-700">
			{env.frozen ? 'Unfreeze' : 'Freeze'}
		</button>
		<button onclick={remove} class="{button} bg-red-700 text-white hover:bg-red-800">Delete environment</button>
	</div>
	<p class="mt-2 text-xs text-slate-500">Freezing blocks every request at once but keeps keys and settings.</p>
</section>
