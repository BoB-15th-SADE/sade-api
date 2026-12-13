import { useQuery } from '@tanstack/react-query';
import { apiGet } from './client';
import type { components } from './schema.gen';

export type NotificationSettings = components['schemas']['NotificationSettingsView'];
export type NotificationSettingsInput = components['schemas']['NotificationSettingsInput'];

export function useNotificationSettings() {
  return useQuery({ queryKey: ['notification-settings'], queryFn: ({ signal }) => apiGet<NotificationSettings>('/notifications/settings', {}, signal), retry: false });
}

export const NOTIFICATION_MEMBERS_EXAMPLE = {
  schema_version: 2,
  users: {
    'developer-a': { enabled: true, destinations: { slack: { user_id: 'U012ABC3456', enabled: true } } },
    'developer-b': { enabled: true, destinations: { slack: { user_id: 'U034DEF5678', enabled: true } } },
  },
  teams: { 'my-org/backend': ['developer-a', 'developer-b'] },
};

const isObject = (value: unknown): value is Record<string, unknown> => Boolean(value) && typeof value === 'object' && !Array.isArray(value);

export function memberCounts(value: unknown) {
  if (!isObject(value) || !isObject(value.users) || !Object.keys(value.users).length
      || (value.schema_version !== undefined && value.schema_version !== 2)
      || (value.teams !== undefined && !isObject(value.teams))) return null;
  let enabledCount = 0;
  for (const user of Object.values(value.users)) {
    if (!isObject(user) || (user.enabled !== undefined && typeof user.enabled !== 'boolean')) return null;
    if (value.schema_version === undefined && typeof user.slack_user_id !== 'string') return null;
    const destinations = value.schema_version === undefined && typeof user.slack_user_id === 'string'
      ? { slack: { user_id: user.slack_user_id } } : user.destinations;
    if (!isObject(destinations) || !Object.keys(destinations).length) return null;
    let active = false;
    for (const destination of Object.values(destinations)) {
      if (!isObject(destination) || typeof destination.user_id !== 'string' || !destination.user_id
          || (destination.enabled !== undefined && typeof destination.enabled !== 'boolean')) return null;
      active ||= destination.enabled !== false;
    }
    if (user.enabled !== false && active) enabledCount++;
  }
  return { memberCount: Object.keys(value.users).length, enabledCount, teamCount: Object.keys(value.teams ?? {}).length };
}
