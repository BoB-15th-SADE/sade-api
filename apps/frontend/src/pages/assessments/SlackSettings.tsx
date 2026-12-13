import { useId } from 'react';
import { Input } from '@/components/ui/input';
import { useT } from '../../i18n/i18n';
import type { ChannelFieldsProps } from './notification-channels';

export function validateSlackCredentials(values: Record<string, string>): string | null {
  return /^xoxb-[A-Za-z0-9-]+$/.test(values.bot_token?.trim() ?? '') ? null : 'Enter a Slack Bot Token starting with xoxb-.';
}

export function SlackConnectionFields({ values, hasCredentials, onChange: update }: ChannelFieldsProps) {
  const t = useT(), id = useId(), token = values.bot_token ?? '';
  const tokenInvalid = Boolean(token.trim() && validateSlackCredentials(values));
  const onChange = (value: string) => update({ bot_token: value });
  return (
      <div className="space-y-2">
        <label htmlFor={`${id}-token`} className="text-sm font-medium">{t('Slack Bot Token')}</label>
        <Input id={`${id}-token`} type="password" autoComplete="new-password" spellCheck={false} maxLength={512}
          value={token} onChange={event => { onChange(event.target.value); }}
          placeholder={hasCredentials ? t('Token saved. Enter a new token only to replace it.') : 'xoxb-…'}
          aria-describedby={`${id}-token-help`} aria-invalid={tokenInvalid || undefined} />
        <p id={`${id}-token-help`} className="text-xs text-muted-foreground">{t(hasCredentials
          ? 'The saved token is encrypted and is not shown again. Leave this field empty to keep it.'
          : 'Enter the Bot User OAuth Token from your Slack app. It needs chat:write and im:write permissions.')}</p>
        {tokenInvalid && <p role="alert" className="text-sm text-danger">{t('Enter a Slack Bot Token starting with xoxb-.')}</p>}
      </div>
  );
}
