import { fireEvent, screen, waitFor } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { beforeEach, describe, expect, it } from 'vitest';
import { NOTIFICATION_MEMBERS_EXAMPLE, type NotificationSettings, type NotificationSettingsInput } from '../../api/notifications';
import { renderApp } from '../../test/render';
import { server } from '../../test/setup';

const saved: NotificationSettings = { version: 2, enabled: true, channels: { slack: { label: 'Slack', enabled: true, has_credentials: true } }, members_filename: 'saved-members.json',
  member_count: 2, enabled_member_count: 2, team_count: 1, updated_at: '2026-12-13T00:00:00Z',
  dashboard_url: window.location.origin + window.location.pathname };

async function open() {
  const app = renderApp('/ai-configuration');
  await screen.findByRole('heading', { name: 'Notification integrations' });
  await screen.findByLabelText('Slack Bot Token');
  return app;
}

function upload(text: string, name = 'members.json') {
  fireEvent.change(screen.getByLabelText('Choose mapping JSON'), { target: { files: [new File([text], name, { type: 'application/json' })] } });
}

describe('Notification settings', () => {
  beforeEach(() => {
    server.use(http.post('/api/v1/ai/providers/:provider/models', () => HttpResponse.json({ models: [], free_only: true })));
  });
  it('saves the token, uploaded membership and notification preference, then restores the saved state', async () => {
    const sent: NotificationSettingsInput[] = [];
    server.events.on('request:start', async ({ request }) => {
      if (request.method === 'PUT' && new URL(request.url).pathname === '/api/v1/notifications/settings') sent.push(await request.clone().json());
    });
    const app = await open();
    expect(screen.getByRole('button', { name: 'Save notification settings' })).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Slack Bot Token'), { target: { value: 'xoxb-test-only' } });
    fireEvent.change(screen.getByLabelText('SADE dashboard URL'), { target: { value: 'https://sade.internal:8443' } });
    upload(JSON.stringify(NOTIFICATION_MEMBERS_EXAMPLE));
    await screen.findByText('2 users, 2 enabled, 1 teams');
    fireEvent.click(screen.getByRole('switch', { name: 'Enable Slack delivery' }));
    fireEvent.click(screen.getByRole('switch', { name: 'Enable automatic notifications' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save notification settings' }));
    await screen.findByText('Notification settings saved.');
    expect(sent).toHaveLength(1);
    expect(sent[0]).toMatchObject({ base_version: 0, channels: { slack: { enabled: true, credentials: { bot_token: 'xoxb-test-only' } } }, members_filename: 'members.json', enabled: true,
      dashboard_url: 'https://sade.internal:8443' });
    expect(JSON.parse(sent[0]!.members_json!)).toEqual(NOTIFICATION_MEMBERS_EXAMPLE);
    expect(screen.getByLabelText('Slack Bot Token')).toHaveValue('');
    expect(screen.getByLabelText('SADE dashboard URL')).toHaveValue('https://sade.internal:8443');
    expect(screen.getByLabelText('Slack Bot Token')).toHaveAttribute('type', 'password');
    expect(screen.getByRole('button', { name: 'Save notification settings' })).toBeDisabled();
    app.unmount();
    await open();
    expect(screen.getByRole('switch', { name: 'Enable automatic notifications' })).toBeChecked();
    expect(screen.getByText('members.json')).toBeInTheDocument();
    expect(screen.getByLabelText('Slack Bot Token')).toHaveValue('');
  });

  it('changes only the enabled flag while retaining a saved token and mapping', async () => {
    let sent: NotificationSettingsInput | undefined;
    server.use(http.get('/api/v1/notifications/settings', () => HttpResponse.json(saved)),
      http.put('/api/v1/notifications/settings', async ({ request }) => {
        sent = await request.json() as NotificationSettingsInput;
        return HttpResponse.json({ ...saved, version: 3, enabled: false });
      }));
    await open();
    expect(screen.getByText('saved-members.json')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('switch', { name: 'Enable automatic notifications' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save notification settings' }));
    await screen.findByText('Notification settings saved.');
    expect(sent).toEqual({ base_version: 2, enabled: false, dashboard_url: saved.dashboard_url, channels: { slack: { enabled: true } } });
  });

  it.each([
    ['{"users":', 'members.json', 'The file is not valid JSON. Check its syntax and try again.'],
    ['{}', 'members.json', 'Use the notification mapping example with GitHub IDs and messenger destinations.'],
    ['{}', 'members.csv', 'Choose a JSON file up to 256 KB.'],
    [' '.repeat(262145), 'members.json', 'Choose a JSON file up to 256 KB.'],
  ])('rejects an invalid upload and allows cancelling the selection', async (text, name, error) => {
    await open();
    upload(text, name);
    await screen.findByText(error);
    expect(screen.getByRole('button', { name: 'Save notification settings' })).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel file selection' }));
    await waitFor(() => expect(screen.queryByText(error)).toBeNull());
  });

  it('requires a token and enabled recipients before saving automatic notifications', async () => {
    await open();
    fireEvent.click(screen.getByRole('switch', { name: 'Enable automatic notifications' }));
    expect(screen.getByRole('alert')).toHaveTextContent('Choose a messenger, add its credentials and register enabled recipients before enabling notifications.');
    expect(screen.getByRole('button', { name: 'Save notification settings' })).toBeDisabled();
  });

  it('shows server validation failures and keeps the selection available for correction', async () => {
    server.use(http.put('/api/v1/notifications/settings', () => HttpResponse.json({ detail: 'Team member is not registered.' }, { status: 422 })));
    await open();
    upload(JSON.stringify({ ...NOTIFICATION_MEMBERS_EXAMPLE, teams: { 'my-org/backend': ['missing-user'] } }));
    await screen.findByText('2 users, 2 enabled, 1 teams');
    fireEvent.click(screen.getByRole('button', { name: 'Save notification settings' }));
    expect(await screen.findByText('Team member is not registered.')).toBeInTheDocument();
    expect(screen.getByText('members.json')).toBeInTheDocument();
  });

  it('shows the Slack form in Korean', async () => {
    renderApp('/ai-configuration', { lang: 'ko' });
    await screen.findByRole('heading', { name: '알림 연동' });
    await screen.findByLabelText('담당자 매핑 JSON 선택');
    expect(screen.getByRole('switch', { name: '자동 알림 활성화' })).not.toBeChecked();
    expect(screen.getByRole('button', { name: '알림 설정 저장' })).toBeDisabled();
  });

  it('still accepts a previous Slack mapping file without requiring a token to save the file', async () => {
    await open();
    upload(JSON.stringify({ users: { 'developer-a': { slack_user_id: 'U012ABC3456', enabled: true } }, teams: {} }));
    await screen.findByText('1 users, 1 enabled, 0 teams');
    fireEvent.click(screen.getByRole('button', { name: 'Save notification settings' }));
    expect(await screen.findByText('Notification settings saved.')).toBeInTheDocument();
    expect(screen.getByRole('switch', { name: 'Enable automatic notifications' })).not.toBeChecked();
  });
});
