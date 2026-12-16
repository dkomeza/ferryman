<script lang="ts">
	import { invalidateAll } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import ErrorBanner from '#lib/components/ErrorBanner.svelte';

	let mode: 'create' | 'upload' = $state('create');
	let error: string | null = $state(null);
	let busy = $state(false);

	// Create a new App through GitHub's manifest flow.
	let name = $state('');
	let org = $state('');

	// Register an existing App.
	let appId: number | null = $state(null);
	let slug = $state('');
	let label = $state('');
	let pem = $state('');

	async function guarded(f: () => Promise<void>) {
		if (busy) return;
		busy = true;
		error = null;
		try {
			await f();
		} catch (e) {
			error = (e as Error).message;
		} finally {
			busy = false;
		}
	}

	const create = (e: SubmitEvent) => {
		e.preventDefault();
		return guarded(async () => {
			const { action_url, manifest } = await api.identityManifest(name.trim(), org.trim());
			// GitHub takes the manifest as a form post, then sends the browser back here.
			const form = document.createElement('form');
			form.method = 'POST';
			form.action = action_url;
			const field = document.createElement('input');
			field.type = 'hidden';
			field.name = 'manifest';
			field.value = JSON.stringify(manifest);
			form.append(field);
			document.body.append(form);
			form.submit();
		});
	};

	const upload = (e: SubmitEvent) => {
		e.preventDefault();
		return guarded(async () => {
			await api.registerIdentity(appId ?? 0, slug.trim(), label.trim(), pem);
			appId = null;
			slug = label = pem = '';
			await invalidateAll();
		});
	};

	async function readKey(e: Event) {
		const file = (e.target as HTMLInputElement).files?.[0];
		if (file) pem = await file.text();
	}

	const input = 'mt-1 block w-full rounded-md border-slate-300 text-sm dark:border-slate-700 dark:bg-slate-800';
	const tab = (on: boolean) =>
		['rounded-md px-3 py-1 text-sm', on ? 'bg-slate-100 font-medium dark:bg-slate-800' : 'text-slate-500'];
</script>

<section class="mt-8 max-w-xl rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
	<h2 class="font-medium">Add an identity</h2>
	<div class="mt-2 flex gap-1">
		<button type="button" class={tab(mode === 'create')} onclick={() => (mode = 'create')}>Create a new App</button>
		<button type="button" class={tab(mode === 'upload')} onclick={() => (mode = 'upload')}>Register an existing App</button>
	</div>

	{#if mode === 'create'}
		<form onsubmit={create} class="mt-3 space-y-3">
			<label class="block text-sm">
				App name
				<input bind:value={name} required maxlength="34" placeholder="ferryman-dev" class={input} />
				<span class="text-xs text-slate-500">GitHub shows the bot as <code>&lt;name&gt;[bot]</code>.</span>
			</label>
			<label class="block text-sm">
				Organization <span class="text-slate-500">(optional, defaults to your account)</span>
				<input bind:value={org} placeholder="CycleIQ" class={input} />
			</label>
			<p class="text-xs text-slate-500">
				You'll confirm on GitHub, then come back here. Ferryman stores the App's key encrypted.
			</p>
			<button disabled={busy} class="rounded-md bg-slate-900 px-3 py-1.5 text-sm font-medium text-white disabled:opacity-50 dark:bg-slate-100 dark:text-slate-900">
				Continue on GitHub
			</button>
		</form>
	{:else}
		<form onsubmit={upload} class="mt-3 space-y-3">
			<div class="flex gap-3">
				<label class="block text-sm">
					App ID
					<input type="number" bind:value={appId} required min="1" class="{input} w-32" />
				</label>
				<label class="block flex-1 text-sm">
					Slug
					<input bind:value={slug} required placeholder="ferryman-dev" class={input} />
				</label>
			</div>
			<label class="block text-sm">
				Display name <span class="text-slate-500">(optional)</span>
				<input bind:value={label} class={input} />
			</label>
			<label class="block text-sm">
				Private key (.pem)
				<input type="file" accept=".pem" onchange={readKey} class="mt-1 block text-sm" />
				<textarea bind:value={pem} required rows="4" placeholder="-----BEGIN RSA PRIVATE KEY-----" class="{input} font-mono text-xs"></textarea>
			</label>
			<p class="text-xs text-slate-500">Ferryman checks the key with GitHub before saving it, and never shows it again.</p>
			<button disabled={busy} class="rounded-md bg-teal-700 px-3 py-1.5 text-sm font-medium text-white disabled:opacity-50">
				Register
			</button>
		</form>
	{/if}
	<ErrorBanner message={error} />
</section>
