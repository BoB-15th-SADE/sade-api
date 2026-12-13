import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent, type PointerEvent } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Link, useLocation, useSearchParams } from 'react-router';
import { ArrowUp, History, LoaderCircle, PanelRightClose, PanelRightOpen, SquarePen, Settings2, Trash2, X } from 'lucide-react';
import { ASK_EVENT, type ImplicitFlowApi } from './ask';
import { MissedFields, checkMissedFields, type FieldCheck } from './missed-fields';
import { useApiDetail } from '../../api/hooks';
import { Method } from '../../components/values';
import { Button } from '@/components/ui/button';
import {
  chatModels, isLocalModel, onAskAI, useAIConfig, useChats,
  type ChatDetail, type ChatInput, type ChatLink, type ChatReply,
} from '../../api/ai';
import { apiGet, request } from '../../api/client';
import { useRun } from '../../api/run';
import { useLang, useT } from '../../i18n/i18n';
import { readFlowParams } from '../flows/params';
import { FILTER_KEYS, readInventoryParams } from '../inventory/params';
import { PROVIDER_NAMES } from './AISettingsPage';
import { shortNumber } from './check-copy';

type DisplayTurn = { question: string; answer: string; apiLinks: ChatLink[]; model: string };
type TimelineTurn = DisplayTurn | { question: string; pending: true } | { fieldId: number; check: FieldCheck };
type ChatRequest = { body: ChatInput; controller: AbortController };

function UserMessage({ children }: { children: string }) {
  return <p className="m-0 ml-auto w-fit max-w-[88%] whitespace-pre-wrap rounded-xl bg-primary-soft px-3.5 py-2.5 text-sm [overflow-wrap:anywhere]">{children}</p>;
}

function LinkedAnswer({ turn, runId, onApiOpen }: { turn: DisplayTurn; runId: string | null; onApiOpen: (apiRef: string) => void }) {
  if (!runId || !turn.apiLinks.length) return turn.answer;
  // The server indexes Unicode code points rather than JavaScript UTF-16 code units.
  const chars = Array.from(turn.answer);
  let end = 0;
  return <>
    {turn.apiLinks.map(link => {
      if (link.start < end || link.start >= link.end || link.end > chars.length) return null;
      const before = chars.slice(end, link.start).join('');
      end = link.end;
      const path = chars.slice(link.start, link.end).join('');
      return <span key={link.start}>{before}
        <Link to={'/apis/' + encodeURIComponent(link.api_ref) + '?run_id=' + encodeURIComponent(runId)}
          state={{ revealFromAssistant: true }}
          onClick={event => {
            if (event.button === 0 && !event.defaultPrevented && !(event.metaKey || event.ctrlKey || event.shiftKey || event.altKey)) {
              onApiOpen(link.api_ref);
            }
          }}
          className="font-medium text-primary-text underline underline-offset-2 hover:text-foreground">{path}</Link>
      </span>;
    })}
    {chars.slice(end).join('')}
  </>;
}

// The API on screen: the detail page (/apis/:ref) or the one open in the inventory side panel (?api=).
function useScreenApi(): string | null {
  const { pathname } = useLocation();
  const [params] = useSearchParams();
  const detail = /^\/apis\/([^/]+)/.exec(pathname);
  if (detail) {
    try { return decodeURIComponent(detail[1]!); } catch { return null; }
  }
  return pathname === '/inventory' || pathname === '/flows' ? params.get('api') : null;
}

// Use the table's normalized filters or the label selected on the service map.
// Never pass arbitrary URL parameters or a partial selection.
function inventoryContext(page: string, search: string) {
  if (page !== '/inventory' && page !== '/flows') return {};
  const params = new URLSearchParams(search);
  const filters: Record<string, string> = {};
  if (page === '/flows') {
    const { mode, api, data } = readFlowParams(params);
    if (mode === 'map' && api === null && data) filters.label = data;
  } else {
    const { query } = readInventoryParams(params);
    for (const key of [...FILTER_KEYS, 'scan_id'] as const) {
      const value = query[key];
      if (value === undefined) continue;
      filters[key] = Array.isArray(value) ? value.join(',') : String(value);
    }
  }
  if (Object.values(filters).some(value => value.length > 512)) return { inventory_filters_incomplete: true };
  return Object.keys(filters).length ? { inventory_filters: filters } : {};
}

// What the panel showed, kept in this browser so a page reload brings it back as it was.
type Remembered = { open?: boolean; collapsed?: boolean; chatId?: string | null; runId?: string | null };
const REMEMBER_KEY = 'sade-chat-state';
const remembered = (): Remembered => {
  try { return JSON.parse(localStorage.getItem(REMEMBER_KEY) ?? '{}') as Remembered; } catch { return {}; }
};
const remember = (next: Remembered) => {
  try { localStorage.setItem(REMEMBER_KEY, JSON.stringify({ ...remembered(), ...next })); } catch { /* a convenience only */ }
};

export function AssessmentAssistant({ implicitFlowApi }: { implicitFlowApi: ImplicitFlowApi | null }) {
  const { run } = useRun();
  const [params] = useSearchParams();
  const [open, setOpenState] = useState(() => remembered().open === true);
  const setOpen = (next: boolean) => { setOpenState(next); remember({ open: next }); };
  const runId = params.get('run_id') ?? (run.kind === 'ready' ? run.runId : null);
  // An API picked on screen with Ask (askSadeAi) stands in for the API in the address until the page changes.
  const { pathname, key } = useLocation();
  const [asked, setAsked] = useState<{ apiRef: string; locationKey: string } | null>(null);
  useEffect(() => {
    const onAsk = (e: Event) => {
      // A new API selection in Flows changes the address without changing the pathname.
      setAsked({ apiRef: (e as CustomEvent<{ apiRef: string }>).detail.apiRef, locationKey: key });
      setOpen(true);
    };
    window.addEventListener(ASK_EVENT, onAsk);
    return () => window.removeEventListener(ASK_EVENT, onAsk);
  });
  const addressApi = useScreenApi();
  const defaultApi = pathname === '/flows' && params.get('mode') === 'api' && implicitFlowApi?.runId === runId
    ? implicitFlowApi.apiRef : null;
  const screenApi = asked?.locationKey === key ? asked.apiRef : addressApi ?? defaultApi;
  const page = pathname.startsWith('/apis/') ? '/apis' : pathname;
  return <AssistantPanel key={runId ?? ''} runId={runId} screenApi={screenApi} page={page} open={open} onOpenChange={setOpen} />;
}

// The panel sits at the right and the page makes room for it, keeping at least MIN_PAGE for the page.
// The panel narrows to fit; only when even its narrowest width leaves too little does it lie over the page.
const MIN_PAGE = 640;
const EDGES = 24; // the shell's insets on both sides and the gap between page and panel
const WIDTH = { min: 320, max: 720, initial: 400, step: 16, key: 'sade-chat-width' };
const RAIL = 48;
const savedWidth = () => {
  try { const w = Number(localStorage.getItem(WIDTH.key)); return w >= WIDTH.min && w <= WIDTH.max ? w : WIDTH.initial; } catch { return WIDTH.initial; }
};
// The widest panel that still leaves the page MIN_PAGE beside the sidebar.
function roomForPanel() {
  const sidebar = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--sade-sbw')) || 0;
  return Math.min(WIDTH.max, window.innerWidth - sidebar - EDGES - MIN_PAGE);
}

function useRoomForPanel() {
  const [room, setRoom] = useState(roomForPanel);
  useEffect(() => {
    const update = () => setRoom(roomForPanel());
    window.addEventListener('resize', update);
    return () => window.removeEventListener('resize', update);
  }, []);
  return room;
}

// The API sent with the question, shown above the box; the user can leave it out.
function ScreenApi({ runId, apiRef, onRemove }: { runId: string; apiRef: string; onRemove: () => void }) {
  const t = useT(), detail = useApiDetail(runId, apiRef);
  if (!detail.data) return null;
  const api = detail.data;
  return <div className="mb-2 flex min-w-0 items-center gap-2 rounded-md border border-line bg-background px-2 py-1 text-xs">
    <span className="shrink-0 text-muted-foreground">{t('Current API')}</span>
    <Method method={api.method} />
    <code className="min-w-0 flex-1 truncate">{api.path_template}</code>
    <button type="button" onClick={onRemove} className="shrink-0 rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
      aria-label={t('Ask without {api}', { api: api.method + ' ' + api.path_template })} title={t('Ask without this API')}>
      <X className="size-3.5" />
    </button>
  </div>;
}

function AssistantPanel({ runId, screenApi, page, open, onOpenChange }: {
  runId: string | null;
  screenApi: string | null;
  page: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const t = useT(), { lang } = useLang(), cache = useQueryClient();
  const { pathname, search, key } = useLocation();
  const config = useAIConfig(open);
  const models = chatModels(config.data);
  const [picked, setPicked] = useState<string | null>(null);
  const active = config.data?.context.active_provider;
  const choice = models.find(m => m.key === picked) ?? models.find(m => m.provider.provider === active) ?? models[0] ?? null;
  const provider = choice?.provider ?? null;
  const [view, setView] = useState<'chat' | 'history'>('chat');
  // The conversation of this run open before a reload, read before anything is written back.
  const [chatId, setChatId] = useState<string | null>(() => {
    const last = remembered();
    return runId && last.runId === runId ? last.chatId ?? null : null;
  });
  const [memoryChatId, setMemoryChatId] = useState<string | null>(() => {
    const last = remembered();
    return runId && last.runId !== runId ? last.chatId ?? null : null;
  });
  const [checkId, setCheckId] = useState<string | null>(null);
  const [input, setInput] = useState('');
  const [turns, setTurns] = useState<TimelineTurn[]>([]);
  const chats = useChats(runId, open && view === 'history');
  const messages = useRef<HTMLDivElement>(null);
  const fieldSequence = useRef(0);
  const pendingCheck = useRef<AbortController | null>(null);
  const composer = useRef<HTMLTextAreaElement>(null);
  const pending = useRef<AbortController | null>(null);
  const [collapsed, setCollapsed] = useState(() => remembered().collapsed === true);
  const [width, setWidth] = useState(savedWidth);
  const room = useRoomForPanel();
  const docked = room >= WIDTH.min;
  const revealApi = (apiRef: string) => {
    if (!docked || pathname === '/apis/' + encodeURIComponent(apiRef)) setCollapsed(true);
  };
  // The width shown: the chosen width, narrowed to the room the page leaves when docked.
  const shown = docked ? Math.min(width, room) : Math.min(width, window.innerWidth - 16);
  // How much room the page leaves on its right (Shell reads --sade-chat-push).
  useEffect(() => {
    const push = open && docked ? (collapsed ? RAIL : shown) + 8 : 0;
    document.documentElement.style.setProperty('--sade-chat-push', push + 'px');
    return () => { document.documentElement.style.removeProperty('--sade-chat-push'); };
  }, [open, docked, collapsed, shown]);
  const resize = (next: number) => {
    const w = Math.min(docked ? room : WIDTH.max, Math.max(WIDTH.min, Math.round(next)));
    setWidth(w);
    try { localStorage.setItem(WIDTH.key, String(w)); } catch { /* the width is only a convenience */ }
  };
  const dragStart = (event: PointerEvent<HTMLDivElement>) => {
    event.preventDefault();
    const handle = event.currentTarget;
    handle.setPointerCapture(event.pointerId);
    const move = (e: globalThis.PointerEvent) => resize(window.innerWidth - e.clientX - 8);
    const stop = () => { handle.removeEventListener('pointermove', move); handle.removeEventListener('pointerup', stop); };
    handle.addEventListener('pointermove', move);
    handle.addEventListener('pointerup', stop);
  };
  const dragKey = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === 'ArrowLeft') { event.preventDefault(); resize(shown + WIDTH.step); }
    if (event.key === 'ArrowRight') { event.preventDefault(); resize(shown - WIDTH.step); }
  };
  // The screen API the user removed; moving to another API brings the new one back.
  const [left, setLeft] = useState<{ ref: string; key: string } | null>(null);
  const focusApi = runId && screenApi && !(left?.key === key && left.ref === screenApi) ? screenApi : null;
  const chat = useMutation({
    mutationFn: async ({ body, controller }: ChatRequest) =>
      (await request<ChatReply>('POST', '/ai/chat', { body, signal: controller.signal })).data,
    retry: false,
    gcTime: 0,
    onSuccess: (result, { body, controller }) => {
      if (controller.signal.aborted) return;
      setChatId(result.chat_id);
      setMemoryChatId(null);
      setTurns(previous => previous.map(turn => 'pending' in turn
        ? { question: body.question, answer: result.answer, apiLinks: result.api_links, model: result.model } : turn));
      void cache.invalidateQueries({ queryKey: ['ai-chats', runId] });
    },
    onError: (_error, { body, controller }) => {
      if (controller.signal.aborted) return;
      setTurns(previous => previous.filter(turn => !('pending' in turn)));
      setInput(previous => previous || body.question);
    },
    onSettled: (_result, _error, { controller }) => {
      if (pending.current === controller) pending.current = null;
    },
  });
  const opening = useMutation({ mutationFn: (id: string) => apiGet<ChatDetail>('/ai/chats/' + id) });
  function openSaved(id: string) {
    // Mutation callbacks belong to the most recent selection and are detached by opening.reset().
    opening.mutate(id, {
      onSuccess: detail => {
        resetRequests();
        setChatId(detail.id);
        setMemoryChatId(null);
        setCheckId(detail.check_id ?? null);
        setTurns(detail.items.map(turn => ({ question: turn.question, answer: turn.answer, apiLinks: turn.api_links, model: turn.model })));
        setInput('');
        setView('chat');
      },
      onError: () => setChatId(null),
    });
  }
  const remove = useMutation({
    mutationFn: async (id: string) => { await request('DELETE', '/ai/chats/' + id); return id; },
    onSuccess: id => {
      // Deleting the open conversation clears it, and the list stays in view.
      if (id === chatId) { startNew(); setView('history'); }
      void cache.invalidateQueries({ queryKey: ['ai-chats', runId] });
    },
  });

  function resetRequests() {
    pending.current?.abort();
    pending.current = null;
    pendingCheck.current?.abort();
    pendingCheck.current = null;
    chat.reset();
  }

  function startNew(question = '', fromCheck: string | null = null) {
    opening.reset();
    resetRequests();
    if (runId) remember({ chatId: null, runId });
    setChatId(null);
    setMemoryChatId(null);
    setCheckId(fromCheck);
    setTurns([]);
    setInput(question);
    setView('chat');
    composer.current?.focus();
  }

  // "Ask AI" from a check opens a new conversation tied to that check; a saved conversation opens as it was.
  useEffect(() => onAskAI(detail => {
    onOpenChange(true);
    setCollapsed(false);
    if (detail.chatId) openSaved(detail.chatId);
    else startNew(detail.question ?? '', detail.checkId ?? null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }), []);
  useEffect(() => () => {
    pending.current?.abort();
    pendingCheck.current?.abort();
  }, []);
  useEffect(() => { remember({ collapsed }); }, [collapsed]);
  useEffect(() => { if (runId && chatId) remember({ chatId, runId }); }, [chatId, runId]);
  useEffect(() => {
    if (chatId) openSaved(chatId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(() => {
    if (open && messages.current) messages.current.scrollTop = messages.current.scrollHeight;
  }, [open, collapsed, turns, chat.isPending, chat.isError, view]);
  useEffect(() => {
    if (open && !collapsed && runId) composer.current?.focus();
  }, [open, collapsed, runId]);

  // Reserve the row when requested, so a slow check and a chat reply can finish in either order.
  const findFields = async () => {
    if (!runId || pendingCheck.current || opening.isPending) return;
    const controller = new AbortController();
    pendingCheck.current = controller;
    const fieldId = ++fieldSequence.current;
    setTurns(previous => [...previous, { fieldId, check: { status: 'pending' } }]);
    const check = await checkMissedFields(runId, controller.signal);
    if (controller.signal.aborted) return;
    pendingCheck.current = null;
    setTurns(previous => previous.map(turn => 'fieldId' in turn && turn.fieldId === fieldId ? { fieldId, check } : turn));
  };
  const sendQuestion = (question: string) => {
    if (!runId || !question || pending.current || opening.isPending) return;
    const controller = new AbortController();
    pending.current = controller;
    setTurns(previous => [...previous, { question, pending: true }]);
    chat.mutate({
      body: { run_id: runId, question, language: lang, provider: provider?.provider, model: choice?.model, api_refs: focusApi ? [focusApi] : [], page,
              ...inventoryContext(page, search),
              ...(chatId ? { chat_id: chatId } : { check_id: checkId, memory_chat_id: memoryChatId }) },
      controller,
    });
    setInput('');
    composer.current?.focus();
  };
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (provider) sendQuestion(input.trim());
  };
  const where = provider ? t(isLocalModel(provider) ? 'Your question and analysis summary go only to your own model server.'
    : 'Your question and analysis summary are sent to {name}.', { name: PROVIDER_NAMES[provider.provider] }) : null;
  if (!open) return <Button size="icon" aria-label={t('Open SADE AI chat')} title={t('SADE AI')} onClick={() => onOpenChange(true)}
    className="fixed right-5 bottom-5 z-30 size-12 rounded-full bg-[#405bb0] shadow-lg hover:bg-[#344f9d] sm:right-8 sm:bottom-7">
    <img src="/logo-white.svg" alt="" width={22} height={27} className="h-[27px] w-[22px] object-contain" />
  </Button>;
  // A panel of its own: a lighter surface and a border set it apart from the page; over the page it also casts a shadow.
  const frame = 'fixed top-(--sade-shell-inset) right-(--sade-shell-inset) bottom-(--sade-shell-inset) z-[45] flex rounded-xl border border-line bg-card '
    + (docked ? '' : 'shadow-[-12px_0_32px_rgba(0,0,0,.45)]');
  if (collapsed) return <aside aria-label={t('SADE AI')} className={frame + ' flex-col items-center gap-2 py-3'} style={{ width: RAIL }}>
    <Button type="button" variant="ghost" size="icon" aria-label={t('Expand SADE AI')} title={t('Expand SADE AI')} onClick={() => setCollapsed(false)}>
      <PanelRightOpen />
    </Button>
    <img src="/logo-white.svg" alt="" width={20} height={25} className="h-[25px] w-5 object-contain invert dark:invert-0" />
    {turns.length > 0 && <span className="text-xs text-muted-foreground tabular-nums" title={t('{n} questions', { n: turns.length })}>{turns.length}</span>}
  </aside>;
  return <aside data-ui aria-label={t('SADE AI')} className={frame + ' max-w-[calc(100vw-16px)] flex-col overflow-hidden'} style={{ width: shown }}>
        <div role="separator" aria-orientation="vertical" aria-label={t('Resize SADE AI')} tabIndex={0}
          aria-valuemin={WIDTH.min} aria-valuemax={docked ? room : WIDTH.max} aria-valuenow={shown}
          onPointerDown={dragStart} onKeyDown={dragKey} onDoubleClick={() => resize(WIDTH.initial)}
          className="absolute top-0 bottom-0 -left-1 z-10 w-2 cursor-col-resize touch-none hover:bg-primary/30 focus-visible:bg-primary/40 focus-visible:outline-none" />
        <header className="flex shrink-0 items-center gap-3 border-b border-line px-4 py-3">
          <img src="/logo-white.svg" alt="" width={22} height={28} className="h-7 w-[22px] object-contain invert dark:invert-0" />
          <div className="min-w-0 flex-1">
            <h2 className="m-0 text-base font-semibold">{t('SADE AI')}</h2>
            {checkId && <p className="m-0 truncate text-xs text-muted-foreground">{t('About check {n}', { n: shortNumber(checkId) })}</p>}
          </div>
          <div className="flex shrink-0 items-center gap-0.5">
            <Button type="button" variant="ghost" size="icon" aria-pressed={view === 'history'} disabled={!runId}
              aria-label={t('Previous conversations')} title={t('Previous conversations')} onClick={() => setView(view === 'history' ? 'chat' : 'history')}>
              <History />
            </Button>
            <Button type="button" variant="ghost" size="icon" disabled={!runId || (!turns.length && !input && !checkId && view === 'chat')}
              aria-label={t('New conversation')} title={t('New conversation')} onClick={() => startNew()}>
              <SquarePen />
            </Button>
            <Button asChild variant="ghost" size="icon">
              <Link to="/ai-configuration?section=model" aria-label={t('Model settings')} title={t('Model settings')}>
                <Settings2 />
              </Link>
            </Button>
            <Button type="button" variant="ghost" size="icon" aria-label={t('Collapse SADE AI')} title={t('Collapse SADE AI')} onClick={() => setCollapsed(true)}>
              <PanelRightClose />
            </Button>
            <Button type="button" variant="ghost" size="icon" aria-label={t('Close')} onClick={() => onOpenChange(false)}><X /></Button>
          </div>
        </header>
        {view === 'history' ? <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain">
          {chats.isPending ? <p role="status" className="m-0 flex items-center gap-2 px-4 py-4 text-sm text-muted-foreground"><LoaderCircle className="size-4 animate-spin" />{t('Loading')}</p>
            : chats.isError ? <p role="alert" className="m-0 px-4 py-4 text-sm text-danger">{chats.error.message}</p>
            : !chats.data.items.length ? <p className="m-0 px-4 py-10 text-center text-sm text-muted-foreground">{t('No saved conversations for this analysis yet.')}</p>
            : <ul className="m-0 list-none p-0">{chats.data.items.map(c => <li key={c.id} className="flex items-center gap-2 border-b border-line px-2 py-1">
              <button type="button" onClick={() => openSaved(c.id)} className="min-w-0 flex-1 rounded-md px-2 py-2 text-left hover:bg-muted/50">
                <span className="block truncate text-sm">{c.title}</span>
                <span className="mt-0.5 block text-xs text-muted-foreground">
                  {c.check_id ? t('Check {n}', { n: shortNumber(c.check_id) }) + ', ' : ''}{t('{n} questions', { n: c.turns })}, {new Date(c.updated_at).toLocaleString()}
                </span>
              </button>
              <Button type="button" variant="ghost" size="icon" disabled={remove.isPending}
                aria-label={t('Delete conversation {title}', { title: c.title })} title={t('Delete conversation')} onClick={() => remove.mutate(c.id)}>
                <Trash2 />
              </Button>
            </li>)}</ul>}
          {(opening.isError || remove.isError) && <p role="alert" className="m-0 px-4 py-3 text-sm text-danger">{(opening.error ?? remove.error)!.message}</p>}
        </div> : <div ref={messages} role="log" aria-relevant="additions" className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain px-4 py-4">
          {!turns.length && !chat.isPending && !chat.isError && <div className="mx-auto mt-12 max-w-[19rem] text-center">
            <p className="m-0 text-lg font-semibold">{t('What would you like to know?')}</p>
            <p className="mt-2 mb-0 text-sm leading-relaxed text-muted-foreground">{t(runId ? 'Ask about your current API analysis.' : 'Complete an analysis to ask about your APIs.')}</p>
          </div>}
          {turns.map((turn, index) => 'check' in turn ? <div key={'fields-' + turn.fieldId} className="space-y-3">
            <UserMessage>{t('Find missed personal data fields')}</UserMessage>
            <MissedFields check={turn.check} />
          </div> : <div key={index} className="space-y-3">
            <UserMessage>{turn.question}</UserMessage>
            {'pending' in turn ? <p role="status" className="m-0 flex items-center gap-2 text-sm text-muted-foreground"><LoaderCircle className="size-4 animate-spin" />{t('AI is answering…')}</p>
            : <p className="m-0 whitespace-pre-wrap text-sm leading-relaxed [overflow-wrap:anywhere]">
              <LinkedAnswer turn={turn} runId={runId} onApiOpen={revealApi} />
            </p>}
          </div>)}
          {chat.isError && <p role="alert" className="m-0 rounded-lg border border-line px-3 py-2 text-sm text-danger">{chat.error.message}</p>}
        </div>}
        <form className="shrink-0 border-t border-line px-4 py-3" onSubmit={submit}>
          {focusApi && runId && <ScreenApi runId={runId} apiRef={focusApi} onRemove={() => setLeft({ ref: focusApi, key })} />}
          {runId && (provider || focusApi || chatId || memoryChatId) && <div className="mb-2 flex flex-wrap gap-1.5">
            {(focusApi || chatId || memoryChatId) && <button type="button" disabled={chat.isPending || opening.isPending}
              onClick={() => sendQuestion(t('Compare this API with the previous analysis.'))}
              className="inline-flex h-7 items-center gap-1.5 rounded-full border border-line px-2.5 text-xs text-muted-foreground hover:bg-sunk hover:text-foreground disabled:opacity-50">
              <History className="size-3.5" />{t('Compare with previous analysis')}
            </button>}
            {provider && <button type="button" onClick={findFields}
              disabled={opening.isPending || turns.some(turn => 'check' in turn && turn.check.status === 'pending')}
              className="inline-flex h-7 items-center gap-1.5 rounded-full border border-line px-2.5 text-xs text-muted-foreground hover:bg-sunk hover:text-foreground disabled:opacity-50">
              <img src="/logo-white.svg" alt="" className="size-3.5 object-contain invert dark:invert-0" />{t('Find missed personal data fields')}
            </button>}
          </div>}
          <div className="flex items-end gap-2">
            <textarea ref={composer} value={input} onChange={event => setInput(event.target.value)} maxLength={1000} rows={2} disabled={!runId || !provider}
              placeholder={t('Ask about this analysis')} aria-label={t('Ask about this analysis')}
              className="min-w-0 flex-1 resize-none rounded-lg border border-input bg-background px-3 py-2 text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring"
              onKeyDown={event => {
                if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing && event.keyCode !== 229) {
                  event.preventDefault();
                  event.currentTarget.form?.requestSubmit();
                }
              }} />
            <Button type="submit" size="icon" className="size-10" disabled={!runId || !provider || !input.trim() || chat.isPending || opening.isPending} aria-label={t('Ask')}><ArrowUp /></Button>
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1">
            {models.length ? <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
              {t('Model')}
              <select value={choice?.key ?? ''} onChange={event => setPicked(event.target.value)}
                className="max-w-52 truncate rounded-md border border-input bg-background px-1.5 py-1 text-xs text-foreground">
                {models.map(m => <option key={m.key} value={m.key}>
                  {m.model} ({t(isLocalModel(m.provider) ? 'Local' : PROVIDER_NAMES[m.provider.provider])})
                </option>)}
              </select>
            </label> : config.isSuccess && <Link to="/ai-configuration?section=model" className="text-xs text-primary underline">{t('Connect a model in settings first.')}</Link>}
            {where && <p className="m-0 w-full text-xs text-muted-foreground">{where}</p>}
          </div>
        </form>
  </aside>;
}
