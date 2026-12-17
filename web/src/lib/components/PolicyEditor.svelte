<script lang="ts">
	import { untrack } from 'svelte';
	import ErrorBanner from '#lib/components/ErrorBanner.svelte';
	import type { Environment, ExtraRule, Identity, PolicyUpdate } from '#lib/api.ts';

	let {
		env,
		identities,
		onsave
	}: {
		env: Environment;
		identities: Identity[];
		onsave: (p: PolicyUpdate) => Promise<void>;
	} = $props();

	const PRESETS: Record<string, string[]> = {
		'read-only': ['read'],
		contributor: ['read', 'issues', 'comments', 'pull_requests', 'push']
	};
	const CAPS: [string, string][] = [
		['read', 'Read repos, issues and PRs'],
		['issues', 'Open and edit issues'],
		['comments', 'Comment and react'],
		['pull_requests', 'Open and edit PRs'],
		['reviews', 'Review PRs (comment, request changes)'],
		['approve', 'Approve PRs (use a different identity than the author)'],
		['push', 'git push, within the branch rules']
	];
	const KiB = 1024;
	const MiB = 1024 * 1024;

	// Editable copy, reset whenever the saved environment changes.
	function draftOf(e: Environment) {
		return {
			identity_id: e.identity_id,
			preset: e.preset,
			capabilities: { ...e.capabilities },
			repos: e.repos.join('\n'),
			branches: e.git_rules.branches.join('\n'),
			git: { ...e.git_rules },
			extra_rules: e.extra_rules.map((r) => ({ ...r, method: r.method ?? '' })),
			max_body_kib: Math.round(e.max_body / KiB),
			max_push_mib: Math.round(e.max_push / MiB),
			route_reads: e.route_reads
		};
	}
	let draft = $state(untrack(() => draftOf(env)));
	$effect(() => {
		draft = draftOf(env);
	});
	let saving = $state(false);
	let saved = $state(false);
	let error: string | null = $state(null);

	function pickPreset(p: string) {
		draft.preset = p;
		if (PRESETS[p]) {
			for (const [c] of CAPS) draft.capabilities[c] = PRESETS[p].includes(c);
		}
	}

	function addRule() {
		draft.extra_rules.push({ effect: 'deny', kind: 'rest', method: '', pattern: '' });
	}

	const lines = (s: string) =>
		s
			.split('\n')
			.map((l) => l.trim())
			.filter(Boolean);

	async function save(e: SubmitEvent) {
		e.preventDefault();
		saving = true;
		saved = false;
		error = null;
		try {
			await onsave({
				identity_id: draft.identity_id,
				preset: draft.preset,
				capabilities: draft.capabilities,
				repos: lines(draft.repos),
				git_rules: { ...draft.git, branches: lines(draft.branches) },
				extra_rules: draft.extra_rules.map(
					(r): ExtraRule => ({ ...r, method: r.kind === 'rest' && r.method ? r.method : null })
				),
				max_body: draft.max_body_kib * KiB,
				max_push: draft.max_push_mib * MiB,
				route_reads: draft.route_reads
			});
			saved = true;
		} catch (err) {
			error = (err as Error).message;
		} finally {
			saving = false;
		}
	}

	const input = 'rounded-md border-slate-300 text-sm dark:border-slate-700 dark:bg-slate-800';
	const label = 'block text-sm font-medium';
	const hint = 'text-xs text-slate-500';
</script>

<form onsubmit={save} class="mt-3 space-y-6">
	<div>
		<label class={label}>
			Identity
			<select bind:value={draft.identity_id} class="{input} mt-1 block w-80">
				<option value={null}>None</option>
				{#each identities as id (id.id)}
					<option value={id.id}>{id.name} ({id.slug}[bot])</option>
				{/each}
			</select>
		</label>
		<p class="mt-1 text-xs text-slate-500">The GitHub App this environment acts as. Without one it can't reach GitHub.</p>
	</div>

	<fieldset>
		<legend class={label}>Capabilities</legend>
		<div class="mt-1 flex gap-4 text-sm">
			{#each ['read-only', 'contributor', 'custom'] as p (p)}
				<label class="flex items-center gap-1.5">
					<input type="radio" name="preset" checked={draft.preset === p} onchange={() => pickPreset(p)} />
					{p}
				</label>
			{/each}
		</div>
		<div class="mt-2 grid gap-1 sm:grid-cols-2">
			{#each CAPS as [c, text] (c)}
				<label class="flex items-center gap-2 text-sm">
					<input
						type="checkbox"
						bind:checked={draft.capabilities[c]}
						onchange={() => (draft.preset = 'custom')}
						class="rounded"
					/>
					<span><span class="font-mono text-xs">{c}</span> <span class="text-slate-500">{text}</span></span>
				</label>
			{/each}
		</div>
		<p class="mt-1 {hint}">Merging, settings, Actions and webhooks are never allowed.</p>
	</fieldset>

	<div class="grid gap-6 sm:grid-cols-2">
		<label class={label}>
			Repos
			<textarea bind:value={draft.repos} rows="4" placeholder="owner/repo&#10;owner/*" class="{input} mt-1 block w-full font-mono"></textarea>
			<span class={hint}>One per line: <code>owner/repo</code> or <code>owner/*</code>.</span>
		</label>
		<label class={label}>
			Push branches
			<textarea bind:value={draft.branches} rows="4" class="{input} mt-1 block w-full font-mono"></textarea>
			<span class={hint}>Globs, one per line. The default branch is always refused.</span>
		</label>
	</div>

	<fieldset class="flex flex-wrap gap-x-6 gap-y-1 text-sm">
		<legend class="{label} mb-1">Git also allows</legend>
		<label class="flex items-center gap-2"><input type="checkbox" bind:checked={draft.git.force_push} class="rounded" /> force-push</label>
		<label class="flex items-center gap-2"><input type="checkbox" bind:checked={draft.git.delete} class="rounded" /> deleting branches</label>
		<label class="flex items-center gap-2"><input type="checkbox" bind:checked={draft.git.tags} class="rounded" /> tags</label>
		<label class="flex items-center gap-2"><input type="checkbox" bind:checked={draft.git.workflows} class="rounded" /> workflow file changes</label>
	</fieldset>

	<div>
		<span class={label}>Extra rules</span>
		<p class={hint}>Deny wins over allow. REST rules match a method and path glob; GraphQL rules match mutation names.</p>
		{#each draft.extra_rules as r, i (i)}
			<div class="mt-2 flex flex-wrap gap-2">
				<select bind:value={r.effect} class={input}><option>deny</option><option>allow</option></select>
				<select bind:value={r.kind} class={input}><option value="rest">REST</option><option value="graphql">GraphQL</option></select>
				{#if r.kind === 'rest'}
					<select bind:value={r.method} class={input}>
						<option value="">any method</option>
						{#each ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as m (m)}<option>{m}</option>{/each}
					</select>
				{/if}
				<input
					bind:value={r.pattern}
					required
					placeholder={r.kind === 'rest' ? '/repos/*/*/labels/*' : 'addLabelsToLabelable'}
					class="{input} flex-1 font-mono"
				/>
				<button type="button" onclick={() => draft.extra_rules.splice(i, 1)} class="text-sm text-red-700 dark:text-red-400">Remove</button>
			</div>
		{/each}
		<button type="button" onclick={addRule} class="mt-2 text-sm text-teal-700 hover:underline dark:text-teal-400">Add rule</button>
	</div>

	<div class="flex flex-wrap gap-6">
		<label class={label}>
			Max request body (KiB)
			<input type="number" bind:value={draft.max_body_kib} min="1" max="51200" class="{input} mt-1 block w-32" />
		</label>
		<label class={label}>
			Max push (MiB)
			<input type="number" bind:value={draft.max_push_mib} min="1" max="2048" class="{input} mt-1 block w-32" />
		</label>
		<label class="flex items-center gap-2 self-end text-sm">
			<input type="checkbox" bind:checked={draft.route_reads} class="rounded" />
			Route clones and fetches through Ferryman too
		</label>
	</div>

	<div class="flex items-center gap-3">
		<button disabled={saving} class="rounded-md bg-teal-700 px-3 py-1.5 text-sm font-medium text-white hover:bg-teal-800 disabled:opacity-50">
			Save access rules
		</button>
		{#if saved}<span class="text-sm text-teal-700 dark:text-teal-400">Saved</span>{/if}
	</div>
	<ErrorBanner message={error} />
</form>
