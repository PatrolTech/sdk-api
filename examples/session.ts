import { createApiClient, type ApiClient } from '@patroltech/sdk-api';

import { openApiSession } from './oauth';

const RENEW_BEFORE_MS = 60_000;
const JUST_OPENED_MS = 10_000;

interface Session {
  token: string;
  expiresAt: number;
  openedAt: number;
}

/**
 * A client for one PatrolTech user that opens its API session when needed, renews it shortly
 * before it expires and shares each renewal between all the requests that need it.
 *
 * `getOAuthToken` returns the OAuth access token of that user. Refresh it there a few minutes before
 * it expires (`refreshTokens` in ./oauth.ts), one refresh at a time: a session never outlives it.
 *
 * Pass `client.init()` as the last argument of any SDK function. Nothing is global, so a server
 * can keep one client per user.
 */
export function createUserClient(getOAuthToken: () => Promise<string>): ApiClient {
  let current: Session | undefined;
  let opening: Promise<string> | undefined;

  const open = (): Promise<string> => {
    opening ??= (async () => {
      const { token, expiresAt } = await openApiSession(await getOAuthToken());
      current = { token, expiresAt: expiresAt * 1000, openedAt: Date.now() };
      return token;
    })().finally(() => {
      opening = undefined; // a failed attempt is not kept: the next request tries again
    });
    return opening;
  };

  const justOpened = () => !!current && Date.now() - current.openedAt < JUST_OPENED_MS;

  return createApiClient({
    baseUrl: 'https://api.patroltech.online',
    getAccessToken: () =>
      current && (justOpened() || Date.now() < current.expiresAt - RENEW_BEFORE_MS)
        ? current.token
        : open(),
    // A 401 can arrive after another request has already renewed the session: use that one.
    onUnauthorized: () =>
      current && !opening && justOpened() ? Promise.resolve(current.token) : open(),
  });
}
