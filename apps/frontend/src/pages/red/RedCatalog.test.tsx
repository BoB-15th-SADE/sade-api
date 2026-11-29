import { fireEvent, render, screen, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { MemoryRouter } from 'react-router';
import { expect, it } from 'vitest';
import { Providers, testQueryClient } from '../../test/render';
import { server } from '../../test/setup';
import { aktoCatalog } from './akto-catalog';
import { RedTestingPage } from './RedTestingPage';

it('shows the 185 entries in Test setup and runs a linked YAML selection', async () => {
  const runs: string[] = [];
  server.use(
    http.get('*/api/v1/red-checks/catalog', () => HttpResponse.json({ environments: [{
      id: 'local', label: '로컬 QA', label_en: 'Local QA', apis: [{ id: 'orders', service: 'demo',
        method: 'GET', path: '/orders/{id}', scenarios: [{ id: 'login', category: 'authentication',
          label: '로그인', label_en: 'Login', roles: [{ id: 'guest', label: '비회원', label_en: 'Guest',
            expected: '거부', expected_en: 'Denied' }] }] }],
    }] })),
    http.get('*/api/v1/red-checks/akto/catalog', () => HttpResponse.json({ templates: [{
      id: 'CORS_MISCONFIGURATION_ALL_ORIGIN', name: 'All Origin CORS Misconfiguration Detection',
      category: 'CORS', kind: 'passive', executable: true, reason: null, requests: 1,
    }] })),
    http.post('*/api/v1/red-checks/akto/runs', async ({ request }) => {
      const body = await request.json() as { template_id: string };
      return HttpResponse.json({ id: 'akto-1', template_id: body.template_id,
        template_name: 'All Origin CORS Misconfiguration Detection', service: 'demo',
        path: '/orders/{id}', verdict: 'pass', observation: 'Template validation did not match.',
        requests: [{ path: '/orders/1', status_code: 200, outcome: 'pass' }], checked: 1 });
    }),
  );
  server.events.on('request:start', ({ request }) => {
    if (request.method === 'POST' && new URL(request.url).pathname.includes('/red-checks/')) runs.push(request.url);
  });
  render(<Providers client={testQueryClient()} lang="ko">
    <MemoryRouter initialEntries={['/red-testing?tab=catalog']}>
      <RedTestingPage />
    </MemoryRouter>
  </Providers>);

  expect(screen.getByRole('button', { name: '점검 설정' })).toHaveAttribute('aria-current', 'page');
  expect(screen.queryByRole('button', { name: '점검 카탈로그' })).toBeNull();
  expect(await screen.findByText('실행 정의 대조')).toBeVisible();
  expect(screen.getByText('카테고리 20개 / 항목 185개')).toBeVisible();
  expect(await screen.findByText(/185개 항목 중 1개는/)).toBeVisible();
  const search = screen.getByRole('searchbox', { name: '카테고리와 항목 검색' });
  const entries = () => within(screen.getByRole('region', { name: '세부 항목 목록' }));
  const cors = aktoCatalog.find(category => category.id === 'cors')!;

  fireEvent.change(search, { target: { value: '교차출처리소스공유' } });
  expect(entries().getAllByRole('listitem')).toHaveLength(2);
  expect(screen.getByText(cors.reviewKo)).toBeVisible();

  fireEvent.change(search, { target: { value: cors.name.toUpperCase() } });
  expect(entries().getAllByRole('listitem')).toHaveLength(2);
  fireEvent.change(search, { target: { value: cors.tests[1]!.toUpperCase() } });
  expect(entries().getByText(cors.tests[1]!)).toBeVisible();
  expect(entries().queryByText(cors.tests[0]!)).toBeNull();

  fireEvent.change(search, { target: { value: 'no matching entry' } });
  expect(screen.getByText('일치하는 카테고리나 항목이 없습니다.')).toBeVisible();
  fireEvent.click(screen.getByRole('button', { name: '검색 초기화' }));
  expect(search).toHaveValue('');
  expect(search).toHaveFocus();
  fireEvent.click(screen.getByRole('button', { name: /교차 출처 리소스 공유/ }));
  expect(entries().getAllByRole('listitem')).toHaveLength(2);

  expect(runs).toEqual([]);
  fireEvent.click(screen.getByRole('button', { name: /교차 출처 리소스 공유/ }));
  fireEvent.click(screen.getByRole('button', { name: '선택해 실행' }));
  expect(screen.getByRole('radio', { name: 'Akto DAST' })).toBeChecked();
  expect(screen.getByRole('combobox', { name: 'Akto 템플릿' })).toHaveValue('CORS_MISCONFIGURATION_ALL_ORIGIN');
  fireEvent.click(screen.getByRole('button', { name: '한 번 실행' }));
  expect(await screen.findByText('All Origin CORS Misconfiguration Detection: pass')).toBeVisible();
  expect(runs).toHaveLength(1);
  fireEvent.click(screen.getByRole('button', { name: '이 카테고리의 응답 점검 열기' }));
  expect(screen.getByRole('button', { name: '응답 점검' })).toHaveAttribute('aria-current', 'page');
  expect(screen.getByRole('checkbox', { name: '출처 허용 정책' })).toBeChecked();
});
