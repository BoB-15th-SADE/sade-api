import { publicDemo } from '@/lib/public-demo';
import { useQuery } from '@tanstack/react-query';
import { apiGet } from './client';
import type { components } from './schema.gen';

export type AIProviderId = 'gemini' | 'openai' | 'bedrock' | 'openai_compatible';
export type AIProvider = {
  provider: AIProviderId; model: string; region: string; state: string; has_credentials: boolean;
  checked_at: string | null; error_message: string | null; credential_source: string; sdk: string;
  configured?: boolean; base_url?: string; auth_method?: 'aws_keys' | 'api_key';
  // An OpenAI-compatible server inside the customer network; free-only mode lets it run.
  local_endpoint?: boolean;
  // Other models of this provider the chat may use; `model` is the default and the one the connection test checks.
  extra_models?: string[];
};
export type AIControl = { id: string; title: string; url: string };
export type ProviderModels = { models: { id: string; allowed: boolean }[]; free_only: boolean };
export type AIConfig = {
  context: { version: number; business_context: string; infrastructure_md: string; infrastructure_filename: string; active_provider: AIProviderId };
  providers: AIProvider[]; framework: { name: string; version: string; sha256: string; captured_at: string; source_url: string; control_count: number; controls: AIControl[] };
  free_only: boolean;
};
export type ChatInput = components['schemas']['AssessmentChatInput'];
export type ChatReply = components['schemas']['AssessmentChatReply'];
export type ChatSummary = components['schemas']['ChatSummary'];
export type ChatDetail = components['schemas']['ChatDetail'];
export type ChatLink = components['schemas']['AssessmentChatLink'];

export function useAIConfig(enabled = true) {
  return useQuery({ queryKey: ['ai-config'], enabled, queryFn: ({ signal }) => apiGet<AIConfig>('/ai/config', {}, signal), retry: false });
}

// A model the customer runs inside its own network, versus one SADE reaches outside it.
export const isLocalModel = (p: AIProvider) => p.provider === 'openai_compatible' && Boolean(p.local_endpoint);

// The models the chat can answer with: of a provider whose connection is verified, and allowed when the stack
// is free-only (there only the tested free Gemini model, or any model of a server inside the network).
export type ChatModel = { provider: AIProvider; model: string; key: string };
export function chatModels(config: AIConfig | undefined): ChatModel[] {
  return (config?.providers ?? [])
    .filter(p => p.state === 'connected' && (!config?.free_only || p.provider === 'gemini' || isLocalModel(p)))
    .flatMap(p => (config?.free_only && p.provider === 'gemini' ? [p.model] : [p.model, ...(p.extra_models ?? [])])
      .map(model => ({ provider: p, model, key: p.provider + '|' + model })));
}

export function useChats(runId: string | null, enabled = true) {
  return useQuery({
    queryKey: ['ai-chats', runId], enabled: !publicDemo && enabled && runId !== null, retry: false,
    queryFn: ({ signal }) => apiGet<{ items: ChatSummary[] }>('/ai/chats', { run_id: runId }, signal),
  });
}

export function useChat(chatId: string | null) {
  return useQuery({
    queryKey: ['ai-chat', chatId], enabled: !publicDemo && chatId !== null, retry: false,
    queryFn: ({ signal }) => apiGet<ChatDetail>('/ai/chats/' + chatId, {}, signal),
  });
}

// Opens the chat from anywhere (a check's "Ask AI" button): a new conversation with a prefilled question, or a saved one.
export type AskAI = { question?: string; checkId?: string; chatId?: string };
const ASK_EVENT = 'sade:ask-ai';
export const askAI = (detail: AskAI) => window.dispatchEvent(new CustomEvent<AskAI>(ASK_EVENT, { detail }));
export function onAskAI(handler: (detail: AskAI) => void) {
  const listener = (event: Event) => handler((event as CustomEvent<AskAI>).detail);
  window.addEventListener(ASK_EVENT, listener);
  return () => window.removeEventListener(ASK_EVENT, listener);
}
