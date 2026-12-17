<script lang="ts">
	// Stacked bars over days, one axis, hover tooltip per day, legend above.
	import './viz.css';

	type Series = { name: string; color: string };
	type Bar = { label: string; values: number[] };
	let { series, bars }: { series: Series[]; bars: Bar[] } = $props();

	const W = 720;
	const H = 220;
	const PAD = { top: 8, right: 8, bottom: 24, left: 40 };
	const plotW = W - PAD.left - PAD.right;
	const plotH = H - PAD.top - PAD.bottom;

	let max = $derived(Math.max(1, ...bars.map((b) => b.values.reduce((a, v) => a + v, 0))));
	// About four gridlines on a 1/2/5 step, ending at the first one above the data.
	let ticks = $derived.by(() => {
		const raw = max / 4;
		const mag = 10 ** Math.floor(Math.log10(raw));
		const step = Math.max(1, [1, 2, 5, 10].map((m) => m * mag).find((s) => s >= raw) ?? raw);
		const n = Math.ceil(max / step);
		return Array.from({ length: n + 1 }, (_, i) => i * step);
	});
	let top = $derived(ticks.at(-1) || 1);
	let slot = $derived(plotW / Math.max(1, bars.length));
	let barW = $derived(Math.max(1, Math.min(24, slot - 2)));
	const y = (v: number) => PAD.top + plotH - (v / top) * plotH;
	let hover: number | null = $state(null);
	// Label roughly six days on the x axis.
	let every = $derived(Math.max(1, Math.ceil(bars.length / 6)));
</script>

<div class="viz relative">
	<div class="mb-2 flex gap-4 text-xs text-slate-600 dark:text-slate-400">
		{#each series as s (s.name)}
			<span class="flex items-center gap-1.5"><span class="inline-block h-2.5 w-2.5 rounded-sm" style="background: var({s.color})"></span>{s.name}</span>
		{/each}
	</div>
	<svg viewBox="0 0 {W} {H}" class="w-full" role="img" aria-label="Requests per day">
		{#each ticks as t (t)}
			<line x1={PAD.left} x2={W - PAD.right} y1={y(t)} y2={y(t)} stroke="var(--grid)" stroke-width="1" />
			<text x={PAD.left - 6} y={y(t)} dy="0.32em" text-anchor="end" font-size="10" fill="var(--axis)">{t}</text>
		{/each}
		{#each bars as b, i (b.label)}
			{@const x = PAD.left + i * slot + (slot - barW) / 2}
			{#each b.values as v, j (j)}
				{@const below = b.values.slice(0, j).reduce((a, n) => a + n, 0)}
				{#if v > 0}
					<!-- 2px surface gap between stacked segments. -->
					<rect
						{x}
						y={y(below + v)}
						width={barW}
						height={Math.max(0, y(below) - y(below + v) - (j > 0 ? 2 : 0))}
						rx={Math.min(2, barW / 2)}
						fill="var({series[j].color})"
						opacity={hover === null || hover === i ? 1 : 0.5}
					/>
				{/if}
			{/each}
			{#if i % every === 0}
				<text x={x + barW / 2} y={H - 6} text-anchor="middle" font-size="10" fill="var(--axis)">{b.label.slice(5)}</text>
			{/if}
			<!-- Hit target: the whole day column. -->
			<rect
				x={PAD.left + i * slot}
				y={PAD.top}
				width={slot}
				height={plotH}
				fill="transparent"
				role="presentation"
				onmouseenter={() => (hover = i)}
				onmouseleave={() => (hover = null)}
			/>
		{/each}
	</svg>
	{#if hover !== null}
		{@const b = bars[hover]}
		<div
			class="pointer-events-none absolute top-6 rounded-md border border-slate-200 bg-white px-3 py-2 text-xs shadow-sm dark:border-slate-700 dark:bg-slate-900"
			style="left: {Math.min(75, ((PAD.left + hover * slot) / W) * 100)}%"
		>
			<div class="font-medium">{b.label}</div>
			{#each series as s, j (s.name)}
				<div class="flex items-center gap-1.5">
					<span class="inline-block h-2 w-2 rounded-sm" style="background: var({s.color})"></span>
					{s.name}: <span class="tabular-nums">{b.values[j]}</span>
				</div>
			{/each}
		</div>
	{/if}
</div>
