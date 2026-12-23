import { listScans, type ApiClient, type ScanListItem } from '@patroltech/sdk-api';

/**
 * Every scan of an organization in a period, page by page: the next page is only requested when
 * the loop gets there, so stopping early saves requests.
 *
 *     for await (const scan of allScans(createUserClient(accessToken), organizationId, from, to)) …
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
