import { listScans, type ApiClient, type ScanListItem } from '@patroltech/sdk-api';

/**
 * The scans of an organization in a period, page by page: the next page is only requested when
 * the loop gets there, so stopping early saves requests.
 *
 *     for await (const scan of allScans(createUserClient(getOAuthToken), organizationId, from, to)) …
 *
 * Both ends are included. Pages are numbered, so scans that arrive while you read can move others
 * to the next page: ask for a period that has already ended, and drop repeated ids.
 */
export async function* allScans(
  client: ApiClient,
  organizationId: string,
  from: Date,
  to: Date
): AsyncGenerator<ScanListItem> {
  let totalPages = 1;
  for (let page = 1; page <= totalPages; page += 1) {
    const response = await listScans(
      {
        organizationId,
        dateFrom: from.toISOString(),
        dateTo: to.toISOString(),
        page,
        limit: 100, // the maximum
      },
      client.init()
    );
    // Non-2xx responses throw, so this check only narrows the type.
    if (response.status !== 200) return;
    totalPages = response.data.totalPages;
    yield* response.data.results;
  }
}
