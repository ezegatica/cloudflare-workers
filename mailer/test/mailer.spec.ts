import { describe, expect, it } from 'vitest';
import { isValidSenderId, resolveSenderAddress } from '../src/senders';
import { htmlToPlainText } from '../src/templates/shared/layout';
import {
  renderTemplate,
  renderTemplateVersion,
  TEMPLATES,
} from '../src/templates/registry';
import { resolveEffectiveMode } from '../src/mode';

describe('mailer senders', () => {
  it('accepts known SenderIds and rejects literal emails', () => {
    expect(isValidSenderId('alerts-robot')).toBe(true);
    expect(isValidSenderId('no-reply-auth')).toBe(true);
    expect(isValidSenderId('alerts@robot.ezegatica.com')).toBe(false);
    expect(resolveSenderAddress('alerts-spotify')).toContain('alerts@robot.ezegatica.com');
  });
});

describe('mailer templates and versioning', () => {
  it('redacts sensitive auth tokens in persisted params and re-renders redacted HTML', () => {
    const rendered = renderTemplate('auth-verify-email', {
      origin: 'https://sso.eze.net.ar',
      rawToken: 'super-secret-token-123',
      appId: 'dashboard',
    });
    expect(rendered.version).toBe(1);
    expect(rendered.html).toContain('super-secret-token-123');
    expect(rendered.persistedParamsJson).not.toContain('super-secret-token-123');

    const reRendered = renderTemplateVersion(
      'auth-verify-email',
      rendered.version,
      JSON.parse(rendered.persistedParamsJson)
    );
    expect(reRendered.html).not.toContain('super-secret-token-123');
    expect(reRendered.html).toContain('%5BREDACTED%5D');
    expect(reRendered.text).toContain('Verificar correo');
  });

  it('redacts password reset tokens in persisted params', () => {
    const rendered = renderTemplate('auth-reset-password', {
      origin: 'https://sso.eze.net.ar',
      rawToken: 'reset-secret-xyz',
    });
    expect(rendered.html).toContain('reset-secret-xyz');
    expect(rendered.persistedParamsJson).not.toContain('reset-secret-xyz');

    const reRendered = renderTemplateVersion(
      'auth-reset-password',
      rendered.version,
      JSON.parse(rendered.persistedParamsJson)
    );
    expect(reRendered.html).not.toContain('reset-secret-xyz');
    expect(reRendered.html).toContain('%5BREDACTED%5D');
  });

  it('normalizes checkedAtIso deterministically for healthy-qmp-alert', () => {
    const sample = { ...TEMPLATES['healthy-qmp-alert'].sampleVariants.prodDown.params };
    delete (sample as { checkedAtIso?: string }).checkedAtIso;

    const fixedMs = Date.UTC(2026, 11, 20, 15, 0, 0);
    const rendered = renderTemplateVersion('healthy-qmp-alert', 1, sample, fixedMs);
    const persisted = JSON.parse(rendered.persistedParamsJson) as typeof sample;

    expect(persisted.checkedAtIso).toBe('2026-12-20T15:00:00.000Z');
    const reRendered = renderTemplateVersion(
      'healthy-qmp-alert',
      1,
      persisted,
      Date.UTC(2027, 5, 1, 0, 0, 0)
    );
    expect(reRendered.html).toBe(rendered.html);
  });

  it('throws on unknown template version', () => {
    expect(() =>
      renderTemplateVersion(
        'spotify-token-alert',
        99,
        TEMPLATES['spotify-token-alert'].sampleVariants.revoked.params
      )
    ).toThrow(/Unknown version v99/);
  });

  it('renders healthy QMP alert and spotify alert cleanly with plain text fallback', () => {
    const healthy = renderTemplate(
      'healthy-qmp-alert',
      TEMPLATES['healthy-qmp-alert'].sampleVariants.prodDown.params
    );
    expect(healthy.subject).toContain('QMP');
    expect(healthy.html).toContain('PrismaClientInitializationError');
    expect(healthy.text).toContain('production');

    const spotify = renderTemplate(
      'spotify-token-alert',
      TEMPLATES['spotify-token-alert'].sampleVariants.revoked.params
    );
    expect(spotify.subject).toContain('revocado');
    expect(spotify.html).toContain('https://walter.eze.net.ar/admin');
    expect(spotify.text).toContain('invalid_grant');
  });

  it('converts HTML to readable plain text', () => {
    const txt = htmlToPlainText(
      '<style>.a{color:red}</style><p>Hola <b>mundo</b><br><a href="https://ezegatica.com">Entrar</a></p>'
    );
    expect(txt).toContain('Hola mundo');
    expect(txt).toContain('Entrar (https://ezegatica.com)');
    expect(txt).not.toContain('color:red');
  });
});

describe('effective mode resolution', () => {
  it('applies default preview mode only outside production', () => {
    expect(
      resolveEffectiveMode({
        environment: 'production',
        defaultPreviewMode: 'sink',
        modeOverride: 'default',
      })
    ).toBe('send');

    expect(
      resolveEffectiveMode({
        environment: 'preview',
        defaultPreviewMode: 'sink',
        modeOverride: 'default',
      })
    ).toBe('sink');

    expect(
      resolveEffectiveMode({
        environment: 'preview',
        defaultPreviewMode: 'redirect',
        modeOverride: 'default',
      })
    ).toBe('redirect');
  });

  it('lets dashboard overrides win in any environment', () => {
    expect(
      resolveEffectiveMode({
        environment: 'production',
        defaultPreviewMode: 'send',
        modeOverride: 'disabled',
      })
    ).toBe('disabled');

    expect(
      resolveEffectiveMode({
        environment: 'production',
        defaultPreviewMode: 'send',
        modeOverride: 'sink',
      })
    ).toBe('sink');
  });
});
