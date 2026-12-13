import type { ComponentType } from 'react';
import { SlackConnectionFields, validateSlackCredentials } from './SlackSettings';

export type ChannelFieldsProps = {
  values: Record<string, string>;
  hasCredentials: boolean;
  onChange: (values: Record<string, string>) => void;
};

// Add a form alongside each implemented backend adapter. Unimplemented messengers are not advertised.
export const NOTIFICATION_CHANNEL_FORMS: Record<string, {
  Fields: ComponentType<ChannelFieldsProps>;
  validate: (values: Record<string, string>) => string | null;
}> = {
  slack: { Fields: SlackConnectionFields, validate: validateSlackCredentials },
};
