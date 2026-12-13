import { useEffect, useState, type CSSProperties } from 'react';
import { SESSION_BACKGROUND_SCENE } from '../lib/asciiBackgrounds';

interface AsciiBackgroundProps {
	backgroundColor: string;
}

const ENABLED_MEDIA_QUERY =
	'(min-width: 1600px) and (min-height: 820px) and (prefers-reduced-motion: no-preference)';

function canRenderAnimatedBackground(): boolean {
	if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
		return false;
	}
	return window.matchMedia(ENABLED_MEDIA_QUERY).matches;
}

/** Pure-CSS GPU-composited decorative backdrop for desktop screens (>=1600x820). */
export function AsciiBackground({ backgroundColor }: AsciiBackgroundProps) {
	const [enabled, setEnabled] = useState<boolean>(canRenderAnimatedBackground);

	useEffect(() => {
		if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
		const mql = window.matchMedia(ENABLED_MEDIA_QUERY);
		setEnabled(mql.matches);
		const onChange = (event: MediaQueryListEvent) => setEnabled(event.matches);
		mql.addEventListener('change', onChange);
		return () => mql.removeEventListener('change', onChange);
	}, []);

	return (
		<div
			aria-hidden="true"
			className="bg-scene-root pointer-events-none fixed inset-0 overflow-hidden transition-colors duration-300"
			style={{ backgroundColor, '--app-bg': backgroundColor } as CSSProperties}
		>
			{enabled && (
				<>
					{SESSION_BACKGROUND_SCENE === 'aurora-conic' && (
						<>
							<div className="bg-aurora-swirl" />
							<div className="bg-aurora-ribbon" />
						</>
					)}

					{SESSION_BACKGROUND_SCENE === 'spotlight-grid' && (
						<>
							<div className="bg-spot-glow" />
							<div className="bg-grid-base" />
							<div className="bg-grid-beam-h" />
							<div className="bg-grid-beam-v" />
						</>
					)}

					{SESSION_BACKGROUND_SCENE === 'perspective-synth' && (
						<>
							<div className="bg-synth-horizon" />
							<div className="bg-synth-plane-wrap">
								<div className="bg-synth-plane" />
							</div>
						</>
					)}

					{SESSION_BACKGROUND_SCENE === 'floating-orbs' && (
						<>
							<div className="bg-orb-1" />
							<div className="bg-orb-2" />
							<div className="bg-orb-3" />
							<div className="bg-orb-dots" />
						</>
					)}

					{SESSION_BACKGROUND_SCENE === 'radar-ripples' && (
						<>
							<div className="bg-radar-sweep" />
							<div className="bg-radar-ring bg-radar-ring-1" />
							<div className="bg-radar-ring bg-radar-ring-2" />
							<div className="bg-radar-ring bg-radar-ring-3" />
							<div className="bg-radar-ring bg-radar-ring-4" />
						</>
					)}

					{SESSION_BACKGROUND_SCENE === 'meteor-beams' && (
						<>
							<div className="bg-star-dots" />
							<div className="bg-meteor bg-meteor-1" />
							<div className="bg-meteor bg-meteor-2" />
							<div className="bg-meteor bg-meteor-3" />
							<div className="bg-meteor bg-meteor-4" />
							<div className="bg-meteor bg-meteor-5" />
						</>
					)}

					{SESSION_BACKGROUND_SCENE === 'prism-rays' && (
						<>
							<div className="bg-ray bg-ray-1" />
							<div className="bg-ray bg-ray-2" />
							<div className="bg-ray bg-ray-3" />
							<div className="bg-ray bg-ray-4" />
						</>
					)}

					{SESSION_BACKGROUND_SCENE === 'warp-stars' && (
						<>
							<div className="bg-warp-layer bg-warp-1" />
							<div className="bg-warp-layer bg-warp-2" />
							<div className="bg-warp-layer bg-warp-3" />
						</>
					)}

					{SESSION_BACKGROUND_SCENE === 'honeycomb-shimmer' && (
						<>
							<div className="bg-spot-glow" />
							<div className="bg-hex-base" />
						</>
					)}

					{SESSION_BACKGROUND_SCENE === 'eclipse-halo' && (
						<>
							<div className="bg-eclipse-corona" />
							<div className="bg-eclipse-ring" />
						</>
					)}

					{SESSION_BACKGROUND_SCENE === 'silk-waves' && (
						<>
							<div className="bg-silk bg-silk-1" />
							<div className="bg-silk bg-silk-2" />
							<div className="bg-silk bg-silk-3" />
						</>
					)}

					{SESSION_BACKGROUND_SCENE === 'matrix-rain' && (
						<>
							<div className="bg-rain-grid" />
							<div className="bg-rain-drop bg-rain-drop-1" />
							<div className="bg-rain-drop bg-rain-drop-2" />
							<div className="bg-rain-drop bg-rain-drop-3" />
							<div className="bg-rain-drop bg-rain-drop-4" />
							<div className="bg-rain-drop bg-rain-drop-5" />
							<div className="bg-rain-drop bg-rain-drop-6" />
							<div className="bg-rain-drop bg-rain-drop-7" />
						</>
					)}

					{SESSION_BACKGROUND_SCENE === 'kaleido-petals' && (
						<>
							<div className="bg-kaleido-a" />
							<div className="bg-kaleido-b" />
						</>
					)}

					{SESSION_BACKGROUND_SCENE === 'topo-contours' && (
						<>
							<div className="bg-spot-glow" />
							<div className="bg-topo-lines" />
						</>
					)}

					{SESSION_BACKGROUND_SCENE === 'bokeh-drift' && (
						<>
							<div className="bg-bokeh bg-bokeh-1" />
							<div className="bg-bokeh bg-bokeh-2" />
							<div className="bg-bokeh bg-bokeh-3" />
							<div className="bg-bokeh bg-bokeh-4" />
							<div className="bg-bokeh bg-bokeh-5" />
							<div className="bg-bokeh bg-bokeh-6" />
							<div className="bg-bokeh bg-bokeh-7" />
						</>
					)}

					{SESSION_BACKGROUND_SCENE === 'cyber-diamonds' && (
						<>
							<div className="bg-spot-glow" />
							<div className="bg-diamond-base" />
							<div className="bg-diamond-beam-1" />
							<div className="bg-diamond-beam-2" />
						</>
					)}

					<div className="bg-vignette" />
				</>
			)}
		</div>
	);
}
