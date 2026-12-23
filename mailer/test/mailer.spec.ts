import { describe, expect, it } from 'vitest';
import { isValidSenderId, resolveSenderAddress } from '../src/senders';
import { htmlToPlainText } from '../src/templates/shared/layout';
import { renderTemplate, TEMPLATES } from '../src/templates/registry';
import { resolveEffectiveMode } from '../src/mode';

describe('mailer senders', () => {
  it('accepts known SenderIds and rejects literal emails', () => {
    expect(isValidSenderId('alerts-robot')).toBe(true);
    expect(isValidSenderId('no-reply-auth')).toBe(true);
    expect(isValidSenderId('alerts@robot.ezegatica.com')).toBe(false);
    expect(resolveSenderAddress('alerts-spotify')).toContain('alerts@robot.ezegatica.com');
  });
});

describe('mailer templates', () => {
  it('redacts sensitive auth tokens in persisted output', () => {
    const rendered = renderTemplate('auth-verify-email', {
      origin: 'https://sso.eze.net.ar',
      rawToken: 'super-secret-token-123',
      appId: 'dashboard',
    });
    expect(rendered.html).toContain('super-secret-token-123');
    expect(rendered.persistedHtml).not.toContain('super-secret-token-123');
    expect(rendered.persistedHtml).toContain('%5BREDACTED%5D');
    expect(rendered.persistedParamsJson).not.toContain('super-secret-token-123');
    expect(rendered.text).toContain('Verificar correo');
  });

  it('redacts password reset tokens in persisted output', () => {
    const rendered = renderTemplate('auth-reset-password', {
      origin: 'https://sso.eze.net.ar',
      rawToken: 'reset-secret-xyz',
    });
    expect(rendered.html).toContain('reset-secret-xyz');
    expect(rendered.persistedHtml).not.toContain('reset-secret-xyz');
    expect(rendered.persistedParamsJson).not.toContain('reset-secret-xyz');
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
