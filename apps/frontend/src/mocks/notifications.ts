// Development transport only. Credentials are never returned or persisted in the browser.
import { http, HttpResponse } from 'msw/http';
import { memberCounts, type NotificationSettings, type NotificationSettingsInput } from '../api/notifications';

const initial: NotificationSettings = { version: 0, enabled: false, channels: { slack: { label: 'Slack', enabled: false, has_credentials: false } }, members_filename: '',
  member_count: 0, enabled_member_count: 0, team_count: 0, updated_at: null,
  dashboard_url: window.location.origin + window.location.pathname };
let saved = structuredClone(initial);
export function resetNotificationMocks() { saved = structuredClone(initial); }

export const notificationHandlers = [
  http.get('/api/v1/notifications/settings', () => HttpResponse.json(saved)),
  http.put('/api/v1/notifications/settings', async ({ request }) => {
    const body = await request.json() as NotificationSettingsInput;
    if (body.base_version !== saved.version) return HttpResponse.json({ detail: 'Notification settings changed. Reload before saving.' }, { status: 409 });
    let counts = {};
    if (body.members_json) {
      try {
        const members = memberCounts(JSON.parse(body.members_json));
        if (!members) throw new Error('invalid mapping');
        counts = { member_count: members.memberCount, enabled_member_count: members.enabledCount,
          team_count: members.teamCount, members_filename: body.members_filename ?? '' };
      } catch { return HttpResponse.json({ detail: 'Invalid mapping JSON.' }, { status: 422 }); }
    }
    const channels = { ...saved.channels };
    for (const [name, change] of Object.entries(body.channels ?? {})) {
      if (!channels[name]) return HttpResponse.json({ detail: 'Unsupported messenger.' }, { status: 422 });
      channels[name] = { ...channels[name], enabled: change.enabled,
        has_credentials: channels[name].has_credentials || Boolean(change.credentials && Object.values(change.credentials).some(Boolean)) };
    }
    const next = { ...saved, ...counts, enabled: body.enabled, channels, dashboard_url: body.dashboard_url ?? saved.dashboard_url,
      version: saved.version + 1, updated_at: new Date().toISOString() };
    const active = Object.values(channels).filter(channel => channel.enabled);
    if (active.some(channel => !channel.has_credentials) || (next.enabled && (!active.length || !next.enabled_member_count))) {
      return HttpResponse.json({ detail: 'Add credentials and enabled members.' }, { status: 422 });
    }
    saved = next;
    return HttpResponse.json(saved);
  }),
];
