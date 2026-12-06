import { fireEvent, render, screen, within } from '@testing-library/react';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { LangProvider } from '../../i18n/i18n';
import { Pager, pageList } from './Pager';

describe('fixed five-page groups', () => {
  it.each([
    [1, [1, 2, 3, 4, 5]],
    [4, [1, 2, 3, 4, 5]],
    [6, [6, 7, 8, 9, 10]],
    [53, [51, 52, 53, 54, 55]],
    [105, [101, 102, 103, 104, 105]],
    [106, [106]],
  ] as const)('shows the containing group on page %i', (page, expected) => {
    expect(pageList(page, 106)).toEqual(expected);
  });

  it('keeps every current page selectable, ordered and in range at window boundaries', () => {
    for (const pages of [1, 2, 6, 7, 8, 9, 106, 1000]) for (let page = 1; page <= pages; page++) {
      const list = pageList(page, pages);
      const numbers = list.filter((n): n is number => n !== null);
      expect(list.length).toBeLessThanOrEqual(5);
      expect(list).toEqual(numbers);
      expect(numbers).toContain(page);
      expect(numbers.every((n, i) => i === 0 || n === numbers[i - 1]! + 1)).toBe(true);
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
    const previous = pager.getByRole('button', { name: 'Previous 5 pages' });
    const next = pager.getByRole('button', { name: 'Next 5 pages' });
    expect(previous).toBeDisabled();
    const firstGroup = pager.getAllByRole('button', { name: /^Page \d+$/ });
    fireEvent.click(pager.getByRole('button', { name: 'Page 4' }));
    expect(pager.getByText('31-40 of 1054')).toBeInTheDocument();
    expect(pager.getByRole('button', { name: 'Page 4' })).toHaveAttribute('aria-current', 'page');
    expect(pager.getAllByRole('button', { name: /^Page \d+$/ })).toEqual(firstGroup);
    expect(previous).toBeDisabled();
    fireEvent.click(next);
    expect(pager.getByText('51-60 of 1054')).toBeInTheDocument();
    expect(pager.getAllByRole('button', { name: /^Page \d+$/ }).map(b => b.textContent)).toEqual(['6', '7', '8', '9', '10']);
    expect(pager.getByRole('button', { name: 'Page 6' })).toHaveAttribute('aria-current', 'page');
    fireEvent.click(pager.getByRole('button', { name: 'Page 9' }));
    fireEvent.click(previous);
    expect(pager.getByText('1-10 of 1054')).toBeInTheDocument();
    expect(pager.queryByText('…')).toBeNull();
    expect(next).toBeEnabled();
    expect(pager.getByRole('button', { name: 'Previous 5 pages' })).toBe(previous);
    expect(pager.getByRole('button', { name: 'Next 5 pages' })).toBe(next);
  });

  it('does not invent page buttons when fewer than five pages exist', () => {
    render(<LangProvider initial="en"><Pager label="Pages" page={2} size={10} total={22} setPage={() => {}} /></LangProvider>);
    const pager = within(screen.getByRole('navigation', { name: 'Pages' }));
    expect(pager.getAllByRole('button', { name: /^Page \d+$/ }).map(b => b.textContent)).toEqual(['1', '2', '3']);
    expect(pager.queryByText('…')).toBeNull();
  });

  it('disables next on a short final group and returns to the previous group start', () => {
    const setPage = vi.fn();
    render(<LangProvider initial="en"><Pager label="Pages" page={106} size={10} total={1054} setPage={setPage} /></LangProvider>);
    const pager = within(screen.getByRole('navigation', { name: 'Pages' }));
    expect(pager.getAllByRole('button', { name: /^Page \d+$/ }).map(b => b.textContent)).toEqual(['106']);
    expect(pager.getByRole('button', { name: 'Next 5 pages' })).toBeDisabled();
    fireEvent.click(pager.getByRole('button', { name: 'Previous 5 pages' }));
    expect(setPage).toHaveBeenCalledWith(101);
  });

  it('retains previous and next only for cursor pagination', () => {
    render(<LangProvider initial="en"><Pager label="Pages" page={2} size={10} total={30} canNext setPage={() => {}} /></LangProvider>);
    const pager = within(screen.getByRole('navigation', { name: 'Pages' }));
    expect(pager.getAllByRole('button')).toHaveLength(2);
    expect(pager.getByRole('button', { name: 'Next page' })).toBeEnabled();
  });
});
