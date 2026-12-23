import type { ModeOverride, PreviewMode } from './templates/registry';

export type EmailEnvironment = 'production' | 'preview' | 'development';

export function resolveEffectiveMode(params: {
  environment: EmailEnvironment;
  defaultPreviewMode: PreviewMode;
  modeOverride: ModeOverride;
}): 'send' | 'sink' | 'redirect' | 'disabled' {
  if (params.modeOverride === 'disabled') return 'disabled';
  if (params.modeOverride === 'sink') return 'sink';
  if (params.modeOverride === 'redirect') return 'redirect';
  if (params.environment !== 'production') {
    return params.defaultPreviewMode;
  }
  return 'send';
}
