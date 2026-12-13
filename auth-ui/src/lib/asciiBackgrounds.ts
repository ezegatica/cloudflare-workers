export const BACKGROUND_SCENES = [
	'aurora-conic',
	'spotlight-grid',
	'perspective-synth',
	'floating-orbs',
	'radar-ripples',
	'meteor-beams',
	'prism-rays',
	'warp-stars',
	'honeycomb-shimmer',
	'eclipse-halo',
	'silk-waves',
	'matrix-rain',
	'kaleido-petals',
	'topo-contours',
	'bokeh-drift',
	'cyber-diamonds',
] as const;

export type BackgroundScene = (typeof BACKGROUND_SCENES)[number];

function resolveInitialScene(): BackgroundScene {
	if (typeof window !== 'undefined') {
		const requested = new URLSearchParams(window.location.search).get('bg');
		if (requested && (BACKGROUND_SCENES as readonly string[]).includes(requested)) {
			return requested as BackgroundScene;
		}
	}
	return BACKGROUND_SCENES[Math.floor(Math.random() * BACKGROUND_SCENES.length)];
}

export const SESSION_BACKGROUND_SCENE: BackgroundScene = resolveInitialScene();
