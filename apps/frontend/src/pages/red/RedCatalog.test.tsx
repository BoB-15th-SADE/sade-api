import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { expect, it } from 'vitest';
import { Providers, recordRequests, testQueryClient } from '../../test/render';
import { aktoCatalog } from './akto-catalog';
import { RedTestingPage } from './RedTestingPage';

it('opens the reference catalog and filters entries without calling test APIs', () => {
  const requests = recordRequests();
  render(<Providers client={testQueryClient()} lang="ko">
    <MemoryRouter initialEntries={['/red-testing?tab=catalog']}>
      <RedTestingPage />
    </MemoryRouter>
  </Providers>);

  expect(screen.getByRole('button', { name: '점검 카탈로그' })).toHaveAttribute('aria-current', 'page');
  expect(screen.getByText('참고 전용')).toBeVisible();
  expect(screen.getByText('카테고리 20개 / 항목 185개')).toBeVisible();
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

  expect(screen.queryByRole('button', { name: '한 번 실행' })).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: /교차 출처 리소스 공유/ }));
  fireEvent.click(screen.getByRole('button', { name: '이 카테고리의 응답 점검 열기' }));
  expect(screen.getByRole('button', { name: '응답 점검' })).toHaveAttribute('aria-current', 'page');
  expect(screen.getByRole('checkbox', { name: '출처 허용 정책' })).toBeChecked();
  expect(requests().filter(url => url.pathname.startsWith('/api/v1/red-checks/'))).toEqual([]);
});
