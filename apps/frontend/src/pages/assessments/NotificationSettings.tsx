import { useId, useRef, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { FileJson, MessageSquare } from 'lucide-react';
import { request } from '../../api/client';
import { NOTIFICATION_MEMBERS_EXAMPLE, memberCounts, useNotificationSettings, type NotificationSettings as Settings, type NotificationSettingsInput } from '../../api/notifications';
import { Section } from '../../components/section';
import { ErrorState, Loading } from '../../components/states';
import { UploadZone } from '../../components/upload-zone';
import { useT } from '../../i18n/i18n';
import { Switch } from '../policy/ui';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { NOTIFICATION_CHANNEL_FORMS } from './notification-channels';

type Selection = { name: string; text: string; memberCount: number; enabledCount: number; teamCount: number };

function readFile(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error('read_failed'));
    reader.readAsText(file);
  });
}

function NotificationEditor({ data, onSaved }: { data: Settings; onSaved: (data: Settings) => void }) {
  const t = useT(), id = useId(), fileInput = useRef<HTMLInputElement>(null);
  const [enabled, setEnabled] = useState(data.enabled);
  const [connections, setConnections] = useState(() => Object.fromEntries(Object.entries(data.channels).map(([name, channel]) => [name, channel.enabled])));
  const [credentials, setCredentials] = useState<Record<string, Record<string, string>>>({});
  const [dashboardUrl, setDashboardUrl] = useState(data.dashboard_url || window.location.origin + window.location.pathname);
  const [selection, setSelection] = useState<Selection | null>(null);
  const [reading, setReading] = useState(false), [fileError, setFileError] = useState('');
  const memberCount = selection?.memberCount ?? data.member_count;
  const enabledCount = selection?.enabledCount ?? data.enabled_member_count;
  const teamCount = selection?.teamCount ?? data.team_count;
  const filename = selection?.name ?? data.members_filename;
  const hasNewCredentials = (name: string) => Object.values(credentials[name] ?? {}).some(value => value.trim());
  const changed = Boolean(selection || enabled !== data.enabled || dashboardUrl.trim() !== data.dashboard_url
    || Object.entries(connections).some(([name, active]) => active !== data.channels[name]?.enabled)
    || Object.keys(credentials).some(hasNewCredentials));
  const credentialErrors = Object.entries(credentials).some(([name, values]) => hasNewCredentials(name) && NOTIFICATION_CHANNEL_FORMS[name]?.validate(values));
  const selectedChannels = Object.keys(connections).filter(name => connections[name]);
  const missing = selectedChannels.some(name => !(hasNewCredentials(name) || data.channels[name]?.has_credentials))
    || (enabled && (!selectedChannels.length || !enabledCount));
  const save = useMutation({
    mutationFn: async () => {
      const body: NotificationSettingsInput = {
        base_version: data.version, enabled, dashboard_url: dashboardUrl.trim(),
        channels: Object.fromEntries(Object.entries(connections).map(([name, active]) => [name, {
          enabled: active, ...(hasNewCredentials(name) ? { credentials: credentials[name] } : {}),
        }])),
        ...(selection ? { members_json: selection.text, members_filename: selection.name } : {}),
      };
      return (await request<Settings>('PUT', '/notifications/settings', { body })).data;
    },
    onSuccess: next => { setCredentials({}); onSaved(next); },
  });
  const busy = reading || save.isPending;
  const resetFile = () => { setSelection(null); setFileError(''); if (fileInput.current) fileInput.current.value = ''; };

  async function selectFile(file: File) {
    setFileError(''); setSelection(null); save.reset();
    if (!/\.json$/i.test(file.name) || file.size > 262144) { setFileError(t('Choose a JSON file up to 256 KB.')); return; }
    setReading(true);
    try {
      const text = (await readFile(file)).replace(/^\uFEFF/, '');
      let parsed: unknown;
      try { parsed = JSON.parse(text); } catch { setFileError(t('The file is not valid JSON. Check its syntax and try again.')); return; }
      const counts = memberCounts(parsed);
      if (!counts) { setFileError(t('Use the notification mapping example with GitHub IDs and messenger destinations.')); return; }
      setSelection({ name: file.name, text, ...counts });
    } catch { setFileError(t('Could not read the file. Choose it again.')); }
    finally { setReading(false); }
  }

  return <form className="space-y-5 px-5 py-4" onSubmit={event => {
    event.preventDefault(); if (changed && !busy && !fileError && !credentialErrors && !missing) save.mutate();
  }}>
    <fieldset disabled={busy} className="space-y-5">
      {Object.entries(data.channels).map(([name, channel]) => {
        const form = NOTIFICATION_CHANNEL_FORMS[name];
        if (!form) return null;
        const Fields = form.Fields;
        return <div key={name} className="space-y-4 rounded-md border border-line p-4">
          <div className="flex items-center justify-between gap-4">
            <p className="text-sm font-medium">{channel.label}</p>
            <Switch label={t('Enable {channel} delivery', { channel: channel.label })} checked={Boolean(connections[name])}
              onChange={value => { setConnections(previous => ({ ...previous, [name]: value })); save.reset(); }} />
          </div>
          <Fields values={credentials[name] ?? {}} hasCredentials={channel.has_credentials}
            onChange={values => { setCredentials(previous => ({ ...previous, [name]: values })); save.reset(); }} />
        </div>;
      })}
      <div className="space-y-2">
        <label htmlFor={`${id}-members`} className="text-sm font-medium">{t('GitHub to messenger mapping JSON')}</label>
        <UploadZone id={`${id}-members`} inputRef={fileInput} icon={FileJson} accept=".json" selectedName={filename || undefined}
          label={t('Choose mapping JSON')} detail={t('JSON file, up to 256 KB')} validateBatchInHandler
          onChange={event => { const file = event.target.files?.[0]; if (file) void selectFile(file); }} />
        {reading && <p role="status" className="text-xs text-muted-foreground">{t('Reading files…')}</p>}
        {filename && <p className="text-xs text-muted-foreground">{t('{users} users, {enabled} enabled, {teams} teams', { users: memberCount, enabled: enabledCount, teams: teamCount })}</p>}
        {fileError && <p role="alert" className="text-sm text-danger">{fileError}</p>}
        {(selection || fileError) && <Button type="button" size="sm" variant="ghost" onClick={resetFile}>{t('Cancel file selection')}</Button>}
        <details className="text-xs text-muted-foreground">
          <summary className="cursor-pointer">{t('JSON example')}</summary>
          <p className="mt-2">{t('Map each GitHub ID to its messenger destinations. Previous Slack mapping files are also accepted.')}</p>
          <pre className="mt-2 overflow-x-auto rounded-md bg-muted p-3 text-xs">{JSON.stringify(NOTIFICATION_MEMBERS_EXAMPLE, null, 2)}</pre>
        </details>
      </div>
      <div className="space-y-2">
        <label htmlFor={`${id}-url`} className="text-sm font-medium">{t('SADE dashboard URL')}</label>
        <Input id={`${id}-url`} type="url" required={enabled} maxLength={2000} value={dashboardUrl}
          onChange={event => { setDashboardUrl(event.target.value); save.reset(); }} aria-describedby={`${id}-url-help`} />
        <p id={`${id}-url-help`} className="text-xs text-muted-foreground">{t('Used for the detail link in DMs. Enter a SADE address your teammates can open.')}</p>
      </div>
      <div className="flex items-center justify-between gap-4 border-t border-line pt-4">
        <div className="space-y-1">
          <p className="text-sm font-medium">{t('Automatic notifications')}</p>
          <p className="text-xs text-muted-foreground">{t('Send new P1 evidence and existing remediation guidance to assigned owners through enabled messengers. No LLM is used.')}</p>
        </div>
        <Switch label={t('Enable automatic notifications')} checked={enabled} onChange={value => { setEnabled(value); save.reset(); }} />
      </div>
      {missing && <p role="alert" className="text-sm text-danger">{t('Choose a messenger, add its credentials and register enabled recipients before enabling notifications.')}</p>}
    </fieldset>
    {save.error && <p role="alert" className="text-sm text-danger">{save.error instanceof Error ? save.error.message : t('Could not save.')}</p>}
    <div className="flex flex-col justify-end gap-2 border-t border-line pt-3 sm:flex-row">
      <Button type="button" variant="outline" className="h-auto min-h-9 whitespace-normal" disabled={busy || (!changed && !fileError)} onClick={() => {
        setCredentials({}); setEnabled(data.enabled); setConnections(Object.fromEntries(Object.entries(data.channels).map(([name, channel]) => [name, channel.enabled])));
        setDashboardUrl(data.dashboard_url || window.location.origin + window.location.pathname); resetFile(); save.reset();
      }}>{t('Revert')}</Button>
      <Button type="submit" className="h-auto min-h-9 whitespace-normal" disabled={!changed || busy || !!fileError || credentialErrors || missing}>{t(save.isPending ? 'Saving…' : 'Save notification settings')}</Button>
    </div>
  </form>;
}

export function NotificationSettings() {
  const t = useT(), cache = useQueryClient(), config = useNotificationSettings();
  const [saved, setSaved] = useState(false);
  return <Section title={<span className="flex items-center gap-2"><MessageSquare className="size-5 text-muted-foreground" aria-hidden="true" />{t('Notification integrations')}</span>}>
    {config.isPending ? <Loading /> : config.isError
      ? <ErrorState error={config.error} what="Notification settings" onRetry={() => void config.refetch()} />
      : <>
        {saved && <p role="status" className="px-5 pt-4 text-sm text-ok">{t('Notification settings saved.')}</p>}
        <NotificationEditor key={config.data.version} data={config.data} onSaved={next => {
          cache.setQueryData(['notification-settings'], next); setSaved(true);
        }} />
      </>}
  </Section>;
}
