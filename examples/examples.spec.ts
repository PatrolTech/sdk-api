import { afterEach, describe, expect, it, vi } from 'vitest';
import { listRoutes } from '@patroltech/sdk-api';

import { allScans } from './list-all';
import {
  authorizationUrl,
  createPkcePair,
  createState,
  disconnect,
  exchangeCode,
  refreshTokens,
  registerClient,
} from './oauth';
import { printRoutes } from './quick-start';
import { createUserClient } from './session';

/** What the API answers in these tests: the shapes of openapi.public.json, never the real API. */
type Handler = (request: { url: URL; bearer?: string; body?: any }) => Response | Promise<Response>;

function mockApi(handler: Handler) {
  const calls: { method: string; path: string; bearer?: string; body?: any }[] = [];
  vi.stubGlobal('fetch', async (input: string, init: RequestInit = {}) => {
    const url = new URL(input);
    const headers = new Headers(init.headers);
    const bearer = headers.get('authorization')?.replace('Bearer ', '');
    const text = init.body == null ? '' : String(init.body);
    const body = text.startsWith('{')
      ? JSON.parse(text)
      : Object.fromEntries(new URLSearchParams(text));
    calls.push({ method: init.method ?? 'GET', path: url.pathname, bearer, body });
    return handler({ url, bearer, body });
  });
  return calls;
}

const json = (body: unknown, status = 200) => Response.json(body, { status });
const ok = (data: unknown) => json({ success: true, message: 'ok', data });
const tokens = (n: number) => ({
  access_token: `access-${n}`,
  token_type: 'Bearer',
  expires_in: 3600,
  refresh_token: `refresh-${n}`,
  scope: 'read',
});
const agentSession = (token: string, seconds = 900) =>
  json({
    token,
    expires_at: Math.floor(Date.now() / 1000) + seconds,
    scope: 'read',
    user_id: 'u1',
  });

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('oauth.ts', () => {
  it('runs the authorization code flow with PKCE, refreshes and disconnects', async () => {
    const calls = mockApi(({ url, body }) => {
      if (url.pathname === '/oauth/register') return json({ client_id: 'c1' }, 201);
      if (url.pathname === '/oauth/revoke') return new Response(null, { status: 200 });
      return json(tokens(body.grant_type === 'refresh_token' ? 2 : 1));
    });
    const redirect = 'https://app.example.com/callback';
    const clientId = await registerClient(redirect);
    const { verifier, challenge } = await createPkcePair();
    const state = createState();

    const consent = new URL(authorizationUrl(clientId, redirect, challenge, state));
    expect(consent.origin + consent.pathname).toBe('https://api.patroltech.online/oauth/authorize');
    expect(Object.fromEntries(consent.searchParams)).toEqual({
      response_type: 'code',
      client_id: 'c1',
      redirect_uri: redirect,
      scope: 'read',
      state,
      code_challenge: challenge,
      code_challenge_method: 'S256',
    });

    const first = await exchangeCode(
      clientId,
      redirect,
      { code: 'abc', state },
      { state, verifier }
    );
    expect(first).toEqual({ accessToken: 'access-1', refreshToken: 'refresh-1' });
    const second = await refreshTokens(clientId, first.refreshToken);
    expect(second).toEqual({ accessToken: 'access-2', refreshToken: 'refresh-2' });
    await disconnect(clientId, second.refreshToken);

    expect(calls.map((c) => [c.method, c.path, c.bearer])).toEqual([
      ['POST', '/oauth/register', undefined],
      ['POST', '/oauth/token', undefined],
      ['POST', '/oauth/token', undefined],
      ['POST', '/oauth/revoke', undefined],
    ]);
    expect(calls[1].body).toMatchObject({ code: 'abc', code_verifier: verifier });
    expect(calls[2].body).toEqual({
      grant_type: 'refresh_token',
      client_id: 'c1',
      refresh_token: 'refresh-1',
    });
    expect(calls[3].body.token).toBe('refresh-2');
  });

  it('matches the PKCE test vector of RFC 7636', async () => {
    // Appendix B: these 32 bytes give this verifier and this challenge.
    const bytes = Uint8Array.from(atob('dBjftJeZ4CVP+mB92K27uhbUJU1p1r/wW1gFWFOEjXk='), (c) =>
      c.charCodeAt(0)
    );
    vi.spyOn(crypto, 'getRandomValues').mockImplementation((array) => {
      (array as Uint8Array).set(bytes);
      return array;
    });
    expect(await createPkcePair()).toEqual({
      verifier: 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
      challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    });
  });

  it('refuses a callback with another state before sending the code', async () => {
    const calls = mockApi(() => json(tokens(1)));
    await expect(
      exchangeCode(
        'c1',
        'https://app.example.com/callback',
        { code: 'abc', state: 'x' },
        { state: 'y', verifier: 'v' }
      )
    ).rejects.toThrow('state');
    expect(calls).toEqual([]);
  });
});

describe('quick-start.ts', () => {
  it('prints the routes, opening a new session after a 401', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    let opened = 0;
    mockApi(({ url, bearer }) => {
      if (url.pathname === '/oauth/agent-session') return agentSession(`session-${++opened}`);
      if (bearer !== 'session-2') return json({ success: false, message: 'expired' }, 401);
      return ok({ results: [{ name: 'Night round', isActive: true }], count: 1, totalPages: 1 });
    });
    await printRoutes('access-1', 'org1');
    expect(log.mock.calls).toEqual([['Night round (active)']]);
  });
});

describe('session.ts', () => {
  const empty = () => ok({ results: [], count: 0, totalPages: 0 });
  const routes = (client: ReturnType<typeof createUserClient>) =>
    listRoutes({ organizationId: 'org1' }, client.init());

  afterEach(() => vi.useRealTimers());

  it('opens one session for simultaneous requests and renews it before it expires', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    let opened = 0;
    const calls = mockApi(({ url }) =>
      url.pathname === '/oauth/agent-session' ? agentSession(`session-${++opened}`) : empty()
    );
    let oauthToken = 'access-1';
    const client = createUserClient(async () => oauthToken);

    await Promise.all([routes(client), routes(client), routes(client)]);
    expect(opened).toBe(1);

    oauthToken = 'access-2'; // refreshed in the meantime
    vi.setSystemTime(Date.now() + 14.5 * 60_000);
    await Promise.all([routes(client), routes(client)]);
    expect(opened).toBe(2);
    expect(calls.filter((c) => c.path === '/oauth/agent-session').map((c) => c.bearer)).toEqual([
      'access-1',
      'access-2',
    ]);
    expect(calls[calls.length - 1].bearer).toBe('session-2');
  });

  it('shares one renewal between 401s, also those that arrive after it', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    let opened = 0;
    let valid = 'session-1';
    let delay = 0;
    mockApi(async ({ url, bearer }) => {
      if (url.pathname === '/oauth/agent-session') return agentSession(`session-${++opened}`);
      if (bearer === valid) return empty();
      await new Promise((resolve) => setTimeout(resolve, (delay += 5)));
      return json({ success: false, message: 'revoked' }, 401);
    });
    const client = createUserClient(async () => 'access-1');
    await routes(client);

    valid = 'session-2'; // the API ends the first session before its time
    vi.setSystemTime(Date.now() + 5 * 60_000);
    await Promise.all([1, 2, 3, 4, 5].map(() => routes(client)));
    expect(opened).toBe(2);
  });

  it('does not open a session per request when the sessions are short', async () => {
    let opened = 0;
    mockApi(({ url }) =>
      url.pathname === '/oauth/agent-session' ? agentSession(`session-${++opened}`, 50) : empty()
    );
    const client = createUserClient(async () => 'access-1');
    for (let i = 0; i < 5; i += 1) await routes(client);
    expect(opened).toBe(1);
  });

  it('tries again after a failed attempt to open the session', async () => {
    let attempts = 0;
    mockApi(({ url }) => {
      if (url.pathname !== '/oauth/agent-session') return empty();
      return ++attempts === 1 ? json({ error: 'server_error' }, 500) : agentSession('session-1');
    });
    const client = createUserClient(async () => 'access-1');
    await expect(routes(client)).rejects.toMatchObject({ status: 500 });
    await expect(routes(client)).resolves.toMatchObject({ status: 200 });
  });
});

describe('list-all.ts', () => {
  const pages = [[{ id: 'a' }, { id: 'b' }], [{ id: 'c' }]];
  const setUp = () =>
    mockApi(({ url }) => {
      if (url.pathname === '/oauth/agent-session') return agentSession('session-1');
      const { page: _page, ...query } = Object.fromEntries(url.searchParams);
      expect(query).toEqual({
        organizationId: 'org1',
        dateFrom: '2026-12-01T00:00:00.000Z',
        dateTo: '2026-12-31T23:59:59.999Z',
        limit: '100',
      });
      return ok({
        results: pages[Number(url.searchParams.get('page')) - 1],
        count: 3,
        totalPages: 2,
      });
    });
  const december = [new Date('2026-12-01'), new Date('2026-12-31T23:59:59.999Z')] as const;

  it('goes through every page', async () => {
    const calls = setUp();
    const ids: unknown[] = [];
    for await (const scan of allScans(
      createUserClient(async () => 'access-1'),
      'org1',
      ...december
    )) {
      ids.push(scan.id);
    }
    expect(ids).toEqual(['a', 'b', 'c']);
    expect(calls.filter((c) => c.path === '/api/scans')).toHaveLength(2);
  });

  it('does not ask for the next page when the caller stops', async () => {
    const calls = setUp();
    for await (const _scan of allScans(
      createUserClient(async () => 'access-1'),
      'org1',
      ...december
    ))
      break;
    expect(calls.filter((c) => c.path === '/api/scans')).toHaveLength(1);
  });
});
