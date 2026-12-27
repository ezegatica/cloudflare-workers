interface AuthService {
  verifySSO(
    token: string,
    appName: string
  ): Promise<{
    valid: boolean;
    user?: {
      id: string;
      email: string;
      role: string;
      isDisabled?: boolean;
    };
  }>;
}

interface WorkerEnv extends Omit<Env, 'AUTH'> {
  CRON_SECRET?: string;
  AUTH: AuthService;
}

type QmpTarget = 'prod' | 'preview';

const SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
};

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...SECURITY_HEADERS,
    },
  });
}

function resolveQmpBaseUrl(env: WorkerEnv, target: string | null | undefined): string {
  const raw = target === 'preview' ? env.QMP_PREVIEW_API_URL : env.QMP_API_URL;
  if (!raw || typeof raw !== 'string') {
    throw new Error('QMP API URL is not configured');
  }
  const parsed = new URL(raw);
  const isLocalHttp =
    parsed.protocol === 'http:' &&
    (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');
  if (parsed.protocol !== 'https:' && !isLocalHttp) {
    throw new Error('QMP API URL must use HTTPS');
  }
  return raw.replace(/\/+$/, '');
}

async function requireSsoAdmin(
  request: Request,
  env: WorkerEnv
): Promise<{ ok: true; user: NonNullable<Awaited<ReturnType<AuthService['verifySSO']>>['user']> } | { ok: false; response: Response }> {
  const authHeader = request.headers.get('Authorization') || '';
  const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
  const token = match?.[1]?.trim();

  if (!token) {
    return { ok: false, response: json({ error: 'Missing Bearer token' }, 401) };
  }

  let verified: Awaited<ReturnType<AuthService['verifySSO']>>;
  try {
    verified = await env.AUTH.verifySSO(token, env.SSO_APP_NAME || 'dashboard');
  } catch (err) {
    console.error(
      JSON.stringify({
        event: 'sso_verify_error',
        error: err instanceof Error ? err.message : String(err),
      })
    );
    return { ok: false, response: json({ error: 'SSO verification failed' }, 502) };
  }

  if (!verified.valid || !verified.user) {
    return { ok: false, response: json({ error: 'Unauthorized' }, 401) };
  }

  if (verified.user.isDisabled || verified.user.role !== 'admin') {
    return { ok: false, response: json({ error: 'Admin access required' }, 403) };
  }

  return { ok: true, user: verified.user };
}

function parseJsonSafe(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return { raw: text };
  }
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    if (pathname === '/health' && request.method === 'GET') {
      return json({
        ok: true,
        service: 'qmp',
        hasCronSecret: Boolean(env.CRON_SECRET),
      });
    }

    if (pathname === '/api/admin/push/subscribers' && request.method === 'GET') {
      const auth = await requireSsoAdmin(request, env);
      if (!auth.ok) return auth.response;

      if (!env.CRON_SECRET) {
        return json({ error: 'CRON_SECRET not configured in qmp worker' }, 503);
      }

      const target = (url.searchParams.get('target') as QmpTarget | null) ?? 'prod';
      const baseUrl = resolveQmpBaseUrl(env, target);
      const upstream = await fetch(`${baseUrl}/api/cron/morning-push?action=list`, {
        headers: { Authorization: `Bearer ${env.CRON_SECRET}` },
      });
      const text = await upstream.text();
      return json(parseJsonSafe(text), upstream.status);
    }

    if (pathname === '/api/admin/push/send' && request.method === 'POST') {
      const auth = await requireSsoAdmin(request, env);
      if (!auth.ok) return auth.response;

      if (!env.CRON_SECRET) {
        return json({ error: 'CRON_SECRET not configured in qmp worker' }, 503);
      }

      let payload: {
        userId?: unknown;
        title?: unknown;
        body?: unknown;
        target?: unknown;
      };
      try {
        payload = (await request.json()) as typeof payload;
      } catch {
        return json({ error: 'Invalid JSON body' }, 400);
      }

      const userId = typeof payload.userId === 'string' ? payload.userId.trim() : '';
      if (!userId || userId.length > 128) {
        return json({ error: 'userId is required (max 128 chars)' }, 400);
      }

      const title =
        typeof payload.title === 'string' ? payload.title.trim().slice(0, 120) || undefined : undefined;
      const body =
        typeof payload.body === 'string' ? payload.body.trim().slice(0, 500) || undefined : undefined;

      const target = payload.target === 'preview' ? 'preview' : 'prod';
      const baseUrl = resolveQmpBaseUrl(env, target);

      const upstream = await fetch(`${baseUrl}/api/cron/morning-push`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${env.CRON_SECRET}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          userId,
          title,
          body,
        }),
      });
      const text = await upstream.text();

      console.log(
        JSON.stringify({
          event: 'admin_push_send',
          adminId: auth.user.id,
          targetUserId: userId,
          target,
          status: upstream.status,
        })
      );

      return json(parseJsonSafe(text), upstream.status);
    }

    if (pathname === '/api/admin/push/run-cron' && request.method === 'POST') {
      const auth = await requireSsoAdmin(request, env);
      if (!auth.ok) return auth.response;

      if (!env.CRON_SECRET) {
        return json({ error: 'CRON_SECRET not configured in qmp worker' }, 503);
      }

      let payload: { target?: unknown; strictHour?: unknown } = {};
      try {
        payload = (await request.json()) as typeof payload;
      } catch {
        // Optional body
      }

      const target = payload.target === 'preview' ? 'preview' : 'prod';
      const strictHour = payload.strictHour === false ? '0' : '1';
      const baseUrl = resolveQmpBaseUrl(env, target);

      const upstream = await fetch(
        `${baseUrl}/api/cron/morning-push?strictHour=${strictHour}`,
        {
          headers: { Authorization: `Bearer ${env.CRON_SECRET}` },
        }
      );
      const text = await upstream.text();

      console.log(
        JSON.stringify({
          event: 'admin_push_run_cron',
          adminId: auth.user.id,
          target,
          strictHour: strictHour === '1',
          status: upstream.status,
        })
      );

      return json(parseJsonSafe(text), upstream.status);
    }

    return json({ error: 'Not Found' }, 404);
  },

  async scheduled(controller: ScheduledController, env: WorkerEnv): Promise<void> {
    if (!env.CRON_SECRET) {
      console.error(
        JSON.stringify({
          event: 'morning_push_cron_skipped',
          reason: 'missing_cron_secret',
          cron: controller.cron,
        })
      );
      return;
    }

    const baseUrl = resolveQmpBaseUrl(env, 'prod');
    try {
      const res = await fetch(`${baseUrl}/api/cron/morning-push?strictHour=1`, {
        headers: { Authorization: `Bearer ${env.CRON_SECRET}` },
      });
      const text = await res.text();
      console.log(
        JSON.stringify({
          event: 'morning_push_cron',
          cron: controller.cron,
          status: res.status,
          result: parseJsonSafe(text),
        })
      );
    } catch (err) {
      console.error(
        JSON.stringify({
          event: 'morning_push_cron_error',
          cron: controller.cron,
          error: err instanceof Error ? err.message : String(err),
        })
      );
    }
  },
} satisfies ExportedHandler<WorkerEnv>;
