import { fireEvent, render, screen, within } from '@testing-library/react';
import { useState } from 'react';
import { describe, expect, it } from 'vitest';
import { LangProvider } from '../../i18n/i18n';
import { Pager, pageList } from './Pager';

describe('fixed seven-slot pagination', () => {
  it.each([
    [1, [1, 2, 3, 4, 5, null, 106]],
    [4, [1, null, 3, 4, 5, null, 106]],
    [53, [1, null, 52, 53, 54, null, 106]],
    [106, [1, null, 102, 103, 104, 105, 106]],
  ] as const)('shows seven slots on page %i', (page, expected) => {
    expect(pageList(page, 106)).toEqual(expected);
  });

  it('keeps every current page selectable, ordered and in range at window boundaries', () => {
    for (const pages of [1, 2, 6, 7, 8, 9, 106, 1000]) for (let page = 1; page <= pages; page++) {
      const list = pageList(page, pages);
      const numbers = list.filter((n): n is number => n !== null);
      expect(list).toHaveLength(Math.min(7, pages));
      expect(numbers).toContain(page);
      expect(numbers[0]).toBe(1);
      expect(numbers.at(-1)).toBe(pages);
      expect(numbers).toEqual([...new Set(numbers)].sort((a, b) => a - b));
      expect(numbers.every(n => n >= 1 && n <= pages)).toBe(true);
    }
  });

  it('updates the range and active page while preserving the previous and next controls', () => {
    function Example() {
      const [page, setPage] = useState(1);
      return <LangProvider initial="en"><Pager label="Pages" page={page} size={10} total={1054} setPage={setPage} /></LangProvider>;
    }
    render(<Example />);
    const pager = within(screen.getByRole('navigation', { name: 'Pages' }));
    const previous = pager.getByRole('button', { name: 'Previous page' });
    const next = pager.getByRole('button', { name: 'Next page' });
    expect(previous).toBeDisabled();
    fireEvent.click(pager.getByRole('button', { name: 'Page 4' }));
    expect(pager.getByText('31-40 of 1054')).toBeInTheDocument();
    expect(pager.getByRole('button', { name: 'Page 4' })).toHaveAttribute('aria-current', 'page');
    expect(previous).toBeEnabled();
    fireEvent.click(pager.getByRole('button', { name: 'Page 106' }));
    expect(pager.getByText('1051-1054 of 1054')).toBeInTheDocument();
    expect(next).toBeDisabled();
    fireEvent.click(previous);
    expect(pager.getByText('1041-1050 of 1054')).toBeInTheDocument();
    expect(next).toBeEnabled();
    expect(pager.getByRole('button', { name: 'Previous page' })).toBe(previous);
    expect(pager.getByRole('button', { name: 'Next page' })).toBe(next);
  });

  it('does not invent page buttons when fewer than seven pages exist', () => {
    render(<LangProvider initial="en"><Pager label="Pages" page={2} size={10} total={22} setPage={() => {}} /></LangProvider>);
    const pager = within(screen.getByRole('navigation', { name: 'Pages' }));
    expect(pager.getAllByRole('button', { name: /^Page \d+$/ }).map(b => b.textContent)).toEqual(['1', '2', '3']);
    expect(pager.queryByText('…')).toBeNull();
  });

  it('retains previous and next only for cursor pagination', () => {
    render(<LangProvider initial="en"><Pager label="Pages" page={2} size={10} total={30} canNext setPage={() => {}} /></LangProvider>);
    const pager = within(screen.getByRole('navigation', { name: 'Pages' }));
    expect(pager.getAllByRole('button')).toHaveLength(2);
    expect(pager.getByRole('button', { name: 'Next page' })).toBeEnabled();
  });
});
