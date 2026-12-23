import { createApiClient, type ApiClient } from '@patroltech/sdk-api';

import { openApiSession } from './oauth';

/**
 * A client for one PatrolTech user that opens its API session when needed and renews it on a 401.
 * Requests that fail at the same time share one renewal instead of opening a session each.
 *
 * Pass `client.init()` as the last argument of any SDK function. Nothing is global, so a server
 * can keep one client per user.
 */
export function createUserClient(accessToken: string): ApiClient {
  let session: Promise<string> | undefined;

  const openSession = (): Promise<string> => {
    const opening = openApiSession(accessToken).then(({ token }) => token);
    // A failed attempt is not kept: the next request tries again.
    opening.catch(() => {
      if (session === opening) session = undefined;
    });
    session = opening;
    return opening;
  };

  let renewal: Promise<string> | undefined;

  return createApiClient({
    baseUrl: 'https://api.patroltech.online',
    getAccessToken: () => session ?? openSession(),
    onUnauthorized: () => {
      renewal ??= openSession().finally(() => {
        renewal = undefined;
      });
      return renewal;
    },
  });
}
