// Test/development transport only; production builds do not include MSW.
import { http, HttpResponse } from 'msw/http';
import type { AIConfig, ChatDetail, ChatInput } from '../api/ai';

export const MOCK_AI_CONFIG: AIConfig = {
  context: { version: 1, business_context: '', infrastructure_md: '', infrastructure_filename: '', active_provider: 'gemini' },
  free_only: true,
  framework: { name: 'SADE', version: 'framework-test', captured_at: '2026-11-17', sha256: 'test-framework-hash', source_url: 'https://wikidocs.net/book/22142', control_count: 41, controls: [{ id: '3.1.1', title: '중요도 평가', url: 'https://wikidocs.net/484650#311' }] },
  providers: [
    { provider: 'gemini', model: 'gemini-3.5-flash-lite', region: 'us-east-1', state: 'connected', has_credentials: true, checked_at: '2026-11-25T00:00:00Z', error_message: null, credential_source: 'environment', sdk: 'google-genai' },
    { provider: 'openai', model: 'gpt-4.1-mini', region: 'us-east-1', state: 'not_connected', has_credentials: false, checked_at: null, error_message: null, credential_source: 'none', sdk: 'openai' },
    { provider: 'bedrock', model: 'amazon.nova-lite-v1:0', region: 'us-east-1', state: 'not_connected', has_credentials: false, checked_at: null, error_message: null, credential_source: 'none', sdk: 'boto3' },
    { provider: 'openai_compatible', model: 'your-model-id', region: 'us-east-1', state: 'not_connected', has_credentials: false, checked_at: null, error_message: null, credential_source: 'none', sdk: 'openai', configured: false, base_url: '', auth_method: 'aws_keys' },
  ],
};

// Saved conversations the mock server keeps, like ops.ai_chat.
export const mockChats: ChatDetail[] = [];
export function resetAIMocks() { mockChats.length = 0; }

export const aiHandlers = [
  http.get('/api/v1/ai/config', () => HttpResponse.json(MOCK_AI_CONFIG)),
  http.post('/api/v1/ai/chat', async ({ request }) => {
    const body = await request.json() as ChatInput;
    const provider = MOCK_AI_CONFIG.providers.find(p => p.provider === (body.provider ?? 'gemini'))!;
    const answer = body.check_id ? `점검 ${body.check_id}은 대상 API 일부가 기준을 채우지 못했습니다.` : '분석 결과를 기준으로 답변합니다.';
    let chat = mockChats.find(c => c.id === body.chat_id);
    if (!chat) {
      chat = { id: 'chat-' + String(mockChats.length + 1).padStart(32, '0'), run_id: body.run_id, check_id: body.check_id ?? null,
        title: body.question.slice(0, 80), turns: 0, updated_at: new Date().toISOString(), items: [] };
      mockChats.unshift(chat);
    }
    chat.items.push({ question: body.question, answer, provider: provider.provider, model: provider.model, api_links: [], created_at: new Date().toISOString() });
    chat.turns = chat.items.length;
    return HttpResponse.json({ answer, chat_id: chat.id, provider: provider.provider, model: provider.model, api_links: [] });
  }),
  http.get('/api/v1/ai/chats', ({ request }) => {
    const run = new URL(request.url).searchParams.get('run_id');
    return HttpResponse.json({ items: mockChats.filter(c => !run || c.run_id === run).map(({ items: _, ...summary }) => summary) });
  }),
  http.get('/api/v1/ai/chats/:id', ({ params }) => {
    const chat = mockChats.find(c => c.id === params.id);
    return chat ? HttpResponse.json(chat) : HttpResponse.json({ detail: '대화를 찾을 수 없습니다.', status: 404 }, { status: 404 });
  }),
  http.delete('/api/v1/ai/chats/:id', ({ params }) => {
    const index = mockChats.findIndex(c => c.id === params.id);
    if (index >= 0) mockChats.splice(index, 1);
    return new HttpResponse(null, { status: index >= 0 ? 204 : 404 });
  }),
];
