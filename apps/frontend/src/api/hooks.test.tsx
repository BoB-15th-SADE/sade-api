import { act, renderHook, waitFor } from '@testing-library/react';
import { useState } from 'react';
import { describe, expect, it } from 'vitest';
import { API_DETAILS } from '../mocks/data';
import { Providers, recordRequests, testQueryClient } from '../test/render';
import { useApis, useJob } from './hooks';
import type { ApiListQuery } from './types';

const RUN = 'run-20261106-0900';

function renderApis(initial: ApiListQuery) {
  const client = testQueryClient();
  return renderHook(
    () => {
      const [filters, setFilters] = useState(initial);
      return { apis: useApis(RUN, filters), setFilters };
    },
    { wrapper: ({ children }) => <Providers client={client}>{children}</Providers> },
  );
}

const apisCalls = (urls: URL[]) => urls.filter(u => u.pathname === '/api/v1/apis');

describe('useApis cursor paging', () => {
  it('passes next_cursor on "load more" and stops when it is null', async () => {
    const requests = recordRequests();
    const { result } = renderApis({});
    await waitFor(() => expect(result.current.apis.isSuccess).toBe(true));
    expect(result.current.apis.data!.pages[0]!.items).toHaveLength(8);
    expect(apisCalls(requests())[0]!.searchParams.get('cursor')).toBeNull();
    expect(apisCalls(requests())[0]!.searchParams.get('run_id')).toBe(RUN);

    while (result.current.apis.hasNextPage) {
      const pages = result.current.apis.data!.pages.length;
      const cursor = result.current.apis.data!.pages.at(-1)!.next_cursor;
      await act(() => result.current.apis.fetchNextPage());
      await waitFor(() => expect(result.current.apis.data!.pages).toHaveLength(pages + 1));
      expect(apisCalls(requests()).at(-1)!.searchParams.get('cursor')).toBe(cursor);
    }
    const all = result.current.apis.data!.pages.flatMap(p => p.items);
    expect(all).toHaveLength(API_DETAILS.length);
    expect(new Set(all.map(a => a.api_ref)).size).toBe(API_DETAILS.length);
  });

  it('starts again from the first page when filters change', async () => {
    const requests = recordRequests();
    const { result } = renderApis({});
    // Read `data` first: query results only re-render for fields that were read.
    await waitFor(() => expect(result.current.apis.data?.pages).toHaveLength(1));
    await act(() => result.current.apis.fetchNextPage());
    await waitFor(() => expect(result.current.apis.data!.pages).toHaveLength(2));

    act(() => result.current.setFilters({ status: ['shadow'] }));
    await waitFor(() => expect(result.current.apis.data?.pages[0]?.items.every(a => a.status === 'shadow')).toBe(true));
    expect(result.current.apis.data!.pages).toHaveLength(1);
    const last = apisCalls(requests()).at(-1)!;
    expect(last.searchParams.get('status')).toBe('shadow');
    expect(last.searchParams.get('cursor')).toBeNull();
  });
});

describe('useJob', () => {
  it('polls until the job is done, then stops', async () => {
    const requests = recordRequests();
    const client = testQueryClient();
    const { result } = renderHook(() => useJob('job-demo'), {
      wrapper: ({ children }) => <Providers client={client}>{children}</Providers>,
    });
    await waitFor(() => expect(result.current.data?.status).toBe('done'), { timeout: 10_000 });
    const job = result.current.data!;
    expect(Date.parse(job.created_at)).not.toBeNaN();
    expect(Date.parse(job.started_at!)).toBeGreaterThanOrEqual(Date.parse(job.created_at));
    expect(Date.parse(job.finished_at!)).toBeGreaterThanOrEqual(Date.parse(job.started_at!));
    const polls = requests().filter(u => u.pathname === '/api/v1/jobs/job-demo').length;
    await new Promise(r => setTimeout(r, 2_500));
    expect(requests().filter(u => u.pathname === '/api/v1/jobs/job-demo').length).toBe(polls);
  }, 15_000);
});
