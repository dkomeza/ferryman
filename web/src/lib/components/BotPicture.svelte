<script lang="ts">
	import { api, type Identity } from '#lib/api.ts';
	import ErrorBanner from '#lib/components/ErrorBanner.svelte';

	let { identity }: { identity: Identity } = $props();

	const DEFAULT = '/bot-avatar.png';
	// GitHub recommends 200×200 and caps logos at 1 MB; 512 px keeps photos sharp and small.
	const SIZE = 512;
	const MAX_BYTES = 1024 * 1024;

	let open = $state(false);
	let error: string | null = $state(null);
	let picture = $state(DEFAULT); // data: URL of the chosen photo, or the default's path
	let ext = $state('png');
	let settingsUrl: string | null = $state(null);
	let saved = $state(false);
	let bust = $state(0);

	// GitHub serves an App's badge at /in/<app id>.
	let current = $derived(`https://avatars.githubusercontent.com/in/${identity.app_id}?s=96&v=${bust}`);

	async function toggle() {
		open = !open;
		if (open && !settingsUrl) {
			try {
				settingsUrl = (await api.identityGithubSettings(identity.id)).url;
			} catch (e) {
				error = (e as Error).message;
			}
		}
	}

	function readAsDataUrl(file: File): Promise<string> {
		return new Promise((resolve, reject) => {
			const r = new FileReader();
			r.onload = () => resolve(r.result as string);
			r.onerror = () => reject(new Error("Couldn't read that file"));
			r.readAsDataURL(file);
		});
	}

	function loadImage(src: string): Promise<HTMLImageElement> {
		return new Promise((resolve, reject) => {
			const img = new Image();
			img.onload = () => resolve(img);
			img.onerror = () => reject(new Error("That file isn't an image the browser can open"));
			img.src = src;
		});
	}

	/** Centre-crop to a square and scale to SIZE, so GitHub's cropper has nothing to do. */
	async function choose(e: Event) {
		const file = (e.target as HTMLInputElement).files?.[0];
		if (!file) return;
		error = null;
		saved = false;
		try {
			const img = await loadImage(await readAsDataUrl(file));
			const side = Math.min(img.naturalWidth, img.naturalHeight);
			const canvas = document.createElement('canvas');
			canvas.width = canvas.height = SIZE;
			canvas.getContext('2d')!.drawImage(
				img,
				(img.naturalWidth - side) / 2,
				(img.naturalHeight - side) / 2,
				side,
				side,
				0,
				0,
				SIZE,
				SIZE
			);
			let url = canvas.toDataURL('image/png');
			ext = 'png';
			// Photos compress badly as PNG; fall back to JPEG to stay under GitHub's limit.
			if ((url.length * 3) / 4 > MAX_BYTES) {
				url = canvas.toDataURL('image/jpeg', 0.9);
				ext = 'jpg';
			}
			picture = url;
		} catch (err) {
			error = (err as Error).message;
		}
	}

	function useDefault() {
		picture = DEFAULT;
		ext = 'png';
		saved = false;
	}

	/** Save the picture, then open the App's settings, where GitHub takes the upload. */
	function saveAndOpen() {
		const a = document.createElement('a');
		a.href = picture;
		a.download = `${identity.slug}-avatar.${ext}`;
		document.body.append(a);
		a.click();
		a.remove();
		if (settingsUrl) window.open(settingsUrl, '_blank', 'noreferrer');
		saved = true;
	}

	const tile = (on: boolean) => [
		'flex flex-col items-center gap-1 rounded-md border p-2 text-xs',
		on ? 'border-teal-600 ring-1 ring-teal-600' : 'border-slate-200 dark:border-slate-700'
	];
</script>

<div class="mt-3 flex items-center gap-3">
	<img src={current} alt="{identity.slug}[bot]" class="h-10 w-10 rounded-full border border-slate-200 dark:border-slate-700" />
	<button type="button" onclick={toggle} class="text-sm text-teal-700 hover:underline dark:text-teal-400">
		{open ? 'Close' : 'Change profile picture'}
	</button>
</div>

{#if open}
	<div class="mt-3 rounded-md border border-slate-200 p-3 dark:border-slate-800">
		<div class="flex flex-wrap items-start gap-3">
			<button type="button" class={tile(picture === DEFAULT)} onclick={useDefault}>
				<img src={DEFAULT} alt="Default ferry" class="h-16 w-16 rounded-full" />
				Ferryman default
			</button>
			<label class={[...tile(picture !== DEFAULT), 'cursor-pointer']}>
				{#if picture !== DEFAULT}
					<img src={picture} alt="Chosen" class="h-16 w-16 rounded-full object-cover" />
				{:else}
					<span class="flex h-16 w-16 items-center justify-center rounded-full border border-dashed border-slate-300 text-2xl text-slate-400 dark:border-slate-600">+</span>
				{/if}
				Your own photo
				<input type="file" accept="image/png,image/jpeg,image/gif,image/webp" onchange={choose} class="sr-only" />
			</label>
		</div>

		<p class="mt-3 text-xs text-slate-500">
			GitHub doesn't let apps change their picture through its API, so the last step happens on GitHub.
			The button below saves the picture and opens the App's settings. There, under
			<strong>Display information</strong>, click <strong>Upload a logo</strong>, pick the saved file and click
			<strong>Set new avatar</strong>.
		</p>
		<div class="mt-3 flex items-center gap-3">
			<button type="button" onclick={saveAndOpen} disabled={!settingsUrl} class="rounded-md bg-slate-900 px-3 py-1.5 text-sm font-medium text-white disabled:opacity-50 dark:bg-slate-100 dark:text-slate-900">
				Save picture and open GitHub
			</button>
			{#if saved}
				<button type="button" onclick={() => bust++} class="text-sm text-teal-700 hover:underline dark:text-teal-400">
					Done on GitHub? Refresh the picture
				</button>
			{/if}
		</div>
		<ErrorBanner message={error} />
	</div>
{/if}
