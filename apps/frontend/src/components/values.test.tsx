import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { ApiStatus, SensitiveState } from '../api/types';
import { Providers, hintOf, testQueryClient } from '../test/render';
import type { Lang } from '../i18n/i18n';
import { AuthTags, Sensitive, StatusBadge, Text, Usage } from './values';

const show = (ui: React.ReactNode, lang: Lang = 'en') => render(<Providers client={testQueryClient()} lang={lang}>{ui}</Providers>);
const NOT_SHOWN = /undefined|null|NaN/;

describe('StatusBadge', () => {
  it.each<[ApiStatus, string, string]>([
    ['documented', 'Documented', 'Documented'],
    ['not_in_spec', 'Undocumented', 'Undocumented'],
    ['shadow', 'Shadow', 'Shadow'],
    ['unknown', 'Unknown', 'Unknown'],
  ])('%s reads "%s" / "%s" and explains itself', async (status, en, ko) => {
    const { unmount } = show(<StatusBadge status={status} />);
    expect(await hintOf(screen.getByText(en))).not.toBe('');
    unmount();
    show(<StatusBadge status={status} />, 'ko');
    expect(screen.getByText(ko)).toBeInTheDocument();
  });
});

describe('Sensitive', () => {
  it('lists labels when there are any', () => {
    show(<Sensitive labels={['NAME', 'PHONE']} state="analyzed" />);
    expect(screen.getByText('NAME')).toBeInTheDocument();
    expect(screen.getByText('PHONE')).toBeInTheDocument();
  });

  it.each<[SensitiveState, string, string]>([
    ['analyzed', 'None Found', '없음'],
    ['not_analyzed', 'Not Analyzed', '분석 전'],
    ['value_unavailable', 'Values Unavailable', '값 확인 불가'],
  ])('without labels, %s reads "%s" / "%s"', async (state, en, ko) => {
    const { container, unmount } = show(<Sensitive labels={[]} state={state} />);
    expect(await hintOf(screen.getByText(en))).not.toBe('');
    expect(container.textContent).not.toMatch(NOT_SHOWN);
    unmount();
    show(<Sensitive labels={[]} state={state} />, 'ko');
    expect(screen.getByText(ko)).toBeInTheDocument();
  });
});

describe('Usage', () => {
  it('tells "not called" apart from "no service logs"', () => {
    show(
      <>
        <Usage usage={{ calls: 0, last_seen: null, reason: 'not_called' }} />
        <Usage usage={{ calls: 0, last_seen: null, reason: 'no_logs_for_service' }} />
      </>,
    );
    expect(screen.getByText('Not Called')).toBeInTheDocument();
    expect(screen.getByText('No Service Logs')).toBeInTheDocument();
  });

  it('never prints null for a missing last call time', () => {
    const { container } = show(<Usage usage={{ calls: 12, last_seen: null, reason: 'ok' }} />);
    expect(screen.getByText('12')).toBeInTheDocument();
    expect(container.textContent).not.toMatch(NOT_SHOWN);
  });
});

describe('AuthTags', () => {
  it('explains why logs are always unknown', async () => {
    show(<AuthTags auth={{ spec: 'declared', code: 'not_declared', log: 'unknown' }} sources={{ code: true, spec: true, log: true }} />);
    expect(await hintOf(screen.getByText('Logs'))).toMatch(/do not record auth headers/);
    expect(await hintOf(screen.getByText('Spec'))).toMatch(/^Spec: Declared/);
    expect(await hintOf(screen.getByText('Code'))).toMatch(/^Code: Not Declared/);
  });
});

describe('Text', () => {
  it.each([null, undefined, '', '  '])('shows a dash with a reason for %j', async value => {
    const { container } = show(<Text value={value} why="Not recorded" />);
    expect(container.textContent).not.toMatch(NOT_SHOWN);
    expect(await hintOf(screen.getByText('—'))).toBe('Not recorded');
  });
});
