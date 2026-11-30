import { useEffect, useRef, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router';
import { Dialog } from 'radix-ui';
import { Aperture, Building2, Cable, Cloud, KeyRound, LoaderCircle, Sparkles, Upload } from 'lucide-react';
import { request } from '../../api/client';
import { useAIConfig, type AIConfig, type AIProviderId, type AIProvider, type ProviderModels } from '../../api/ai';
import { PageHead } from '../../layout/Shell';
import { ErrorState, Loading } from '../../components/states';
import { Tag } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { Section as Card } from '../../components/section';
import { control } from '../policy/ui';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { cn } from '@/lib/utils';

export const PROVIDER_NAMES: Record<AIProviderId, string> = { gemini: 'Gemini', openai: 'OpenAI', bedrock: 'AWS Bedrock', openai_compatible: 'OpenAI Compatible' };
const DESCRIPTIONS: Record<AIProviderId, string> = {
  gemini: 'Connect a Gemini model to answer questions in SADE AI chat.',
  openai: 'Connect an OpenAI model to answer questions in SADE AI chat.',
  bedrock: 'Connect an Amazon Bedrock model in your AWS region.',
  openai_compatible: 'Connect a model you run, such as Ollama or vLLM, through an OpenAI-compatible endpoint.',
};
function ProviderIcon({ provider }: { provider: AIProviderId }) {
  const Icon = { gemini: Sparkles, openai: Aperture, bedrock: Cloud, openai_compatible: Cable }[provider];
  return <span className="grid size-8 shrink-0 place-items-center text-muted-foreground" aria-hidden="true"><Icon className="size-5" /></span>;
}
function ProviderStatus({ provider: p, compact = false }: { provider: AIProvider; compact?: boolean }) {
  const t = useT();
  const state = p.state === 'connected' ? 'connected' : p.error_message ? 'failed' : p.has_credentials ? 'unverified' : 'not_connected';
  const labels = compact
    ? { connected: 'Connected', failed: 'Failed', unverified: 'Not verified', not_connected: 'Not connected' }
    : { connected: 'Connection verified', failed: 'Connection test failed', unverified: 'Connection not verified', not_connected: 'Not connected' };
  return <Tag tone={p.state === 'connected' ? 'ok' : p.error_message ? 'amber' : 'neutral'}>
    {t(labels[state])}
  </Tag>;
}
function LastChecked({ at }: { at: string | null }) {
  const t = useT();
  return <span className="text-xs text-muted-foreground" title={at ? new Date(at).toLocaleString() : undefined}>{at ? <>{t('Last checked')}: <time dateTime={at}>{new Date(at).toLocaleString()}</time></> : t('Never checked')}</span>;
}
export function AIError({ error }: { error: unknown }) {
  return error ? <p role="alert" className="text-[14px] text-danger">{error instanceof Error ? error.message : String(error)}</p> : null;
}

function ContextEditor({ data }: { data: AIConfig }) {
  const t = useT(), cache = useQueryClient();
  const [business, setBusiness] = useState(data.context.business_context);
  const [infra, setInfra] = useState(data.context.infrastructure_md);
  const [filename, setFilename] = useState(data.context.infrastructure_filename);
  const [provider, setProvider] = useState(data.context.active_provider);
  const [fileError, setFileError] = useState(''), [notice, setNotice] = useState('');
  const changed = business !== data.context.business_context || infra !== data.context.infrastructure_md || filename !== data.context.infrastructure_filename || provider !== data.context.active_provider;
  const save = useMutation({ mutationFn: async () => (await request<AIConfig>('PUT', '/ai/context', { body: {
    base_version: data.context.version, business_context: business, infrastructure_md: infra,
    infrastructure_filename: filename, active_provider: provider,
  } })).data, onSuccess: next => { cache.setQueryData(['ai-config'], next); setNotice(t('Context saved. Future assessments use this version.')); } });
  return <Card title={<span className="flex items-center gap-2"><Building2 className="size-5 text-muted-foreground" aria-hidden="true" />{t('Business context')}</span>}
    aside={<span className="text-xs text-muted-foreground">{t('Context version {n}', { n: data.context.version })}</span>}>
    <form className="space-y-3 px-5 py-4" onSubmit={e => { e.preventDefault(); if (changed && !save.isPending) save.mutate(); }}>
      <fieldset disabled={save.isPending} className="space-y-3">
        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2"><label htmlFor="ai-business" className="text-[14px] font-medium">{t('Company situation')}</label>
            <span className="text-xs tabular-nums text-muted-foreground">{business.length} / 5000</span></div>
          <textarea id="ai-business" className={control + ' h-28 min-h-28 resize-y'} maxLength={5000} value={business}
            placeholder={t('Describe the business, intended public APIs, protected data and authentication rules.')}
            onChange={e => { setBusiness(e.target.value); setNotice(''); }} />
        </div>
        <div className="grid items-start gap-3 min-[1100px]:grid-cols-2">
        <details className="border border-line px-4 py-2.5">
          <summary className="cursor-pointer text-[14px] font-medium">{t('Infrastructure document')}</summary>
          <div className="mt-3 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label htmlFor="ai-infra" className="text-[14px]">{t('Infrastructure Markdown')}</label>
              <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-primary">
                <Upload className="size-3.5" />{t('Import Markdown')}
                <input type="file" accept=".md,.markdown,text/markdown,text/plain" className="sr-only" aria-label={t('Import infrastructure Markdown')}
                  onChange={async e => { const f = e.target.files?.[0]; if (!f) return;
                    if (!/\.(md|markdown)$/i.test(f.name) || f.size > 96000) { setFileError(t('Use a Markdown file under 96 KB.')); return; }
                    const text = await f.text(); if (text.length > 24000) { setFileError(t('The document must be under 24,000 characters.')); return; }
                    setInfra(text); setFilename(f.name); setFileError(''); setNotice(''); e.target.value = '';
                  }} />
              </label>
            </div>
            <textarea id="ai-infra" className={control + ' min-h-40 resize-y font-mono text-xs'} value={infra} maxLength={24000}
              placeholder={t('Describe gateways, services, authentication and network boundaries in Markdown.')}
              onChange={e => { setInfra(e.target.value); setNotice(''); }} />
            <div className="flex flex-wrap justify-between gap-2 text-xs text-muted-foreground"><span>{filename || t('No document imported')}</span><span className="tabular-nums">{infra.length.toLocaleString()} / 24,000</span></div>
            <AIError error={fileError} />
          </div>
        </details>
        <div className="flex min-h-10 flex-wrap items-center justify-end gap-3 max-[1099px]:justify-start"><label htmlFor="ai-active" className="text-[14px]">{t('Default model provider')}</label>
          <select id="ai-active" value={provider} onChange={e => { setProvider(e.target.value as AIProviderId); setNotice(''); }} className={cn(control, 'w-auto max-w-full')}>
            {data.providers.map(p => <option key={p.provider} value={p.provider} disabled={data.free_only && p.provider !== 'gemini' && p.provider !== 'openai_compatible'}>{PROVIDER_NAMES[p.provider]}</option>)}
          </select>
        </div>
        </div>
      </fieldset>
      <details className="text-xs text-muted-foreground"><summary className="cursor-pointer">{t('How context is used')}</summary><p className="mt-2 leading-relaxed">{t('Saved context goes to the model with every chat question. Raw request bodies and secret values are not sent. Common key patterns in documents are redacted, but review your document before saving.')}</p></details>
      <AIError error={save.error} />
      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line pt-3">
        <span role="status" className="text-xs text-muted-foreground">{notice}</span>
        <Button type="submit" disabled={save.isPending || !changed}>{t(save.isPending ? 'Saving…' : 'Save context')}</Button>
      </div>
    </form>
  </Card>;
}

function ProviderEditor({ provider: p, freeOnly, focusModel }: { provider: AIProvider; freeOnly: boolean; focusModel: boolean }) {
  const t = useT(), cache = useQueryClient();
  const deleteButton = useRef<HTMLButtonElement>(null);
  const focusModelField = () => document.getElementById('ai-model')?.focus();
  useEffect(() => {
    if (focusModel) focusModelField();
  }, [focusModel]);
  const [model, setModel] = useState(p.model), [key, setKey] = useState('');
  const savedExtra = (p.extra_models ?? []).join(', ');
  const [extra, setExtra] = useState(savedExtra);
  const extraModels = extra.split(',').map(x => x.trim()).filter(Boolean);
  const [baseUrl, setBaseUrl] = useState(p.base_url ?? ''), [auth, setAuth] = useState(p.auth_method ?? 'aws_keys');
  const [region, setRegion] = useState(p.region), [access, setAccess] = useState(''), [secret, setSecret] = useState(''), [session, setSession] = useState('');
  const [notice, setNotice] = useState(''), [confirmDelete, setConfirmDelete] = useState(false);
  const clearCredentials = () => { setKey(''); setAccess(''); setSecret(''); setSession(''); };
  const reload = (next: AIProvider) => {
    cache.setQueryData<AIConfig>(['ai-config'], old => old ? { ...old, providers: old.providers.map(item => item.provider === next.provider ? next : item) } : old);
    void cache.invalidateQueries({ queryKey: ['ai-config'] });
  };
  const save = useMutation({ mutationFn: async () => (await request<AIProvider>('PUT', '/ai/providers/' + p.provider, { body: {
    model, extra_models: extraModels, region, base_url: baseUrl, auth_method: auth, api_key: key || null,
    access_key_id: access || null, secret_access_key: secret || null, session_token: session || null,
  } })).data, onSuccess: next => { clearCredentials(); setNotice(t('Saved. Test the connection before using it in the chat.')); reload(next); } });
  const test = useMutation({ mutationFn: async () => (await request<AIProvider>('POST', '/ai/providers/' + p.provider + '/test')).data,
    onSuccess: next => { setNotice(t(next.state === 'connected' ? 'Connection verified' : 'Connection test failed')); reload(next); } });
  const remove = useMutation({ mutationFn: async () => (await request<AIProvider>('DELETE', '/ai/providers/' + p.provider)).data,
    onSuccess: next => {
      clearCredentials(); setModel(next.model); setExtra((next.extra_models ?? []).join(', ')); setRegion(next.region); setBaseUrl(next.base_url ?? ''); setAuth(next.auth_method ?? 'aws_keys');
      setNotice(t('Saved provider configuration deleted.')); setConfirmDelete(false); reload(next);
    } });
  const blocked = freeOnly && p.provider !== 'gemini' && p.provider !== 'openai_compatible';
  const changed = model !== p.model || extraModels.join(', ') !== savedExtra || region !== p.region || baseUrl !== (p.base_url ?? '') || auth !== (p.auth_method ?? 'aws_keys') || !!(key || access || secret || session);
  // The provider's own model list: with the saved key when there is one, or the key typed here.
  const models = useMutation({ mutationFn: async () => (await request<ProviderModels>('POST', '/ai/providers/' + p.provider + '/models', { body: {
    api_key: key || null, access_key_id: access || null, secret_access_key: secret || null, session_token: session || null,
    region, base_url: p.provider === 'openai_compatible' ? baseUrl : null, auth_method: auth,
  } })).data });
  const loadModels = models.mutate;
  useEffect(() => {
    if (p.has_credentials || p.provider === 'openai_compatible' && p.base_url) loadModels();
  }, [p.has_credentials, p.provider, p.base_url, loadModels]);
  const options = models.data?.models ?? [];
  const listed = options.length > 0;
  const busy = save.isPending || test.isPending || remove.isPending;
  const configured = p.configured ?? p.credential_source === 'saved';
  return <Card title={<span className="flex items-center gap-2"><ProviderIcon provider={p.provider} />{PROVIDER_NAMES[p.provider]}</span>}
    aside={<div className="flex flex-wrap items-center gap-3"><ProviderStatus provider={p} />
      <Button variant="outline" disabled={blocked || changed || busy || !p.has_credentials} onClick={() => test.mutate()}>
        {test.isPending ? <LoaderCircle className="size-4 animate-spin" /> : <KeyRound className="size-4" />}{t('Test connection')}
      </Button>
    </div>}>
    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-5 py-3">
      <p className="text-[14px] text-muted-foreground">{t(DESCRIPTIONS[p.provider])}</p><LastChecked at={p.checked_at} />
    </div>
    <form className="space-y-5 p-5" onChange={() => setNotice('')} onSubmit={e => { e.preventDefault(); if (!busy) save.mutate(); }}>
      {blocked && <p className="bg-muted px-3 py-2 text-[14px] text-muted-foreground">{t('Free-only mode runs only the free Gemini model and models inside your network. To use this provider, set SADE_AI_FREE_ONLY=0 in .env and restart SADE.')}</p>}
      {freeOnly && p.provider === 'openai_compatible' && <p className="bg-muted px-3 py-2 text-[14px] text-muted-foreground">{t('Free-only mode runs this provider only at an address inside your network, such as host.docker.internal:11434. Leave the API key blank if the server needs none.')}</p>}
      <fieldset disabled={busy} className="grid grid-cols-[minmax(130px,1fr)_minmax(0,2fr)] gap-5 max-[700px]:grid-cols-1">
        <div><p className="text-[14px] font-medium">{t('Credentials')}</p><p className="mt-2 text-xs leading-relaxed text-muted-foreground">{t('Credentials are encrypted on the server. Leaving the key blank keeps the current credential.')}</p></div>
        <div className="min-w-0 space-y-4">
          {p.provider === 'bedrock' && <fieldset className="space-y-2"><legend className="mb-2 text-[14px]">{t('Authentication method')}</legend>
            {(['aws_keys', 'api_key'] as const).map(value => <label key={value} className="mr-4 inline-flex items-center gap-2 text-[14px]">
              <input type="radio" name="bedrock-auth" value={value} checked={auth === value} onChange={() => { setAuth(value); clearCredentials(); }} />{t(value === 'aws_keys' ? 'AWS access keys' : 'Bedrock API key')}</label>)}
          </fieldset>}
          {p.provider === 'bedrock' && <label className="grid gap-2 text-[14px]" htmlFor="ai-region">{t('AWS Region')}<Input id="ai-region" required value={region} onChange={e => setRegion(e.target.value)} /></label>}
          {p.provider === 'bedrock' && auth === 'aws_keys' ? <>
            <label className="grid gap-2 text-[14px]" htmlFor="ai-access">{t('Access key ID')}<Input id="ai-access" type="password" value={access} onChange={e => setAccess(e.target.value)} autoComplete="new-password" placeholder={t(p.has_credentials && auth === (p.auth_method ?? 'aws_keys') ? 'Key configured. Enter only to replace it.' : 'Enter an access key ID')} /></label>
            <label className="grid gap-2 text-[14px]" htmlFor="ai-secret">{t('Secret access key')}<Input id="ai-secret" type="password" value={secret} onChange={e => setSecret(e.target.value)} autoComplete="new-password" /></label>
            <label className="grid gap-2 text-[14px]" htmlFor="ai-session">{t('Session token (optional)')}<Input id="ai-session" type="password" value={session} onChange={e => setSession(e.target.value)} autoComplete="new-password" /></label>
          </> : <label className="grid gap-2 text-[14px]" htmlFor="ai-key">{t(p.provider === 'bedrock' ? 'Bedrock API key' : 'API key')}<Input id="ai-key" type="password" value={key} onChange={e => setKey(e.target.value)}
            placeholder={t(p.has_credentials && (p.provider !== 'bedrock' || auth === (p.auth_method ?? 'aws_keys')) ? 'Key configured. Enter only to replace it.' : 'Enter an API key')} autoComplete="new-password" /></label>}
          {p.provider === 'openai_compatible' && <label className="grid gap-2 text-[14px]" htmlFor="ai-base-url">{t('Base URL')}<Input id="ai-base-url" type="url" required value={baseUrl} placeholder={t('Base URL')} onChange={e => setBaseUrl(e.target.value)} autoComplete="off" /></label>}
          <div className="flex items-end gap-2">
            {listed ? (
              <label className="grid max-w-sm flex-1 gap-2 text-[14px]" htmlFor="ai-model">{t('Model')}
                <select id="ai-model" required value={model} onChange={e => setModel(e.target.value)} className={cn(control, 'h-9 w-full')}>
                  {!options.some(o => o.id === model) && <option value={model}>{model}</option>}
                  {options.map(o => <option key={o.id} value={o.id} disabled={!o.allowed}>{o.id}{o.allowed ? '' : ` (${t('free-only mode')})`}</option>)}
                </select>
              </label>
            ) : (
              <label className="grid max-w-sm flex-1 gap-2 text-[14px]" htmlFor="ai-model">{t('Model ID')}<Input id="ai-model" required maxLength={200} value={model} onChange={e => setModel(e.target.value)} autoComplete="off" /></label>
            )}
            <Button type="button" variant="outline" disabled={models.isPending || (!p.has_credentials && !key && !access && p.provider !== 'openai_compatible')} onClick={() => loadModels()}>
              {models.isPending ? <LoaderCircle className="size-4 animate-spin" /> : null}{t('Load models')}
            </Button>
          </div>
          {models.isError && <AIError error={models.error} />}
          {listed ? (
            <fieldset className="max-w-sm"><legend className="mb-2 text-[14px]">{t('Other models for the chat (optional)')}</legend>
              <div className="max-h-40 space-y-1 overflow-y-auto rounded-md border border-line p-2 text-[13.5px]">
                {options.filter(o => o.allowed && o.id !== model).map(o => (
                  <label key={o.id} className="flex items-center gap-2 font-mono">
                    <input type="checkbox" checked={extraModels.includes(o.id)} disabled={!extraModels.includes(o.id) && extraModels.length >= 8}
                      onChange={e => setExtra((e.target.checked ? [...extraModels, o.id] : extraModels.filter(x => x !== o.id)).join(', '))} />{o.id}
                  </label>
                ))}
              </div>
            </fieldset>
          ) : (
            <label className="grid max-w-sm gap-2 text-[14px]" htmlFor="ai-extra-models">{t('Other model IDs (optional)')}
              <Input id="ai-extra-models" maxLength={1700} value={extra} onChange={e => setExtra(e.target.value)} autoComplete="off" placeholder={t('Separate with commas')} />
              <span className="text-xs text-muted-foreground">{t('The chat can also pick these models with the same key. The connection test checks only the model above.')}</span>
            </label>
          )}
        </div>
      </fieldset>
      <AIError error={save.error || test.error || remove.error || p.error_message} />
      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line pt-4">
        <span role="status" className="text-xs text-muted-foreground">{notice || t(configured ? 'Configuration saved' : 'No saved configuration')}</span>
        <div className="ml-auto flex gap-2"><Button ref={deleteButton} type="button" variant="outline" disabled={busy || !configured} onClick={() => setConfirmDelete(true)}>{t('Delete')}</Button>
          <Button type="submit" disabled={busy || !changed}>{t(save.isPending ? 'Saving…' : 'Save provider')}</Button></div>
      </div>
    </form>
    <Dialog.Root open={confirmDelete} onOpenChange={value => { if (!remove.isPending) setConfirmDelete(value); }}>
      <Dialog.Portal><Dialog.Overlay className="fixed inset-0 z-50 bg-black/30" />
        <Dialog.Content onCloseAutoFocus={e => { e.preventDefault(); if (remove.isSuccess) focusModelField(); else deleteButton.current?.focus(); }} className="fixed top-1/2 left-1/2 z-50 w-[min(440px,calc(100vw-32px))] -translate-x-1/2 -translate-y-1/2 space-y-4 border bg-card p-5 shadow-card">
          <Dialog.Title className="text-[15px] font-semibold">{t('Delete provider configuration?')}</Dialog.Title>
          <Dialog.Description className="text-[14px] leading-relaxed text-muted-foreground">{t('Delete the saved configuration for {provider}? Assessment history and environment credentials are retained.', { provider: PROVIDER_NAMES[p.provider] })}</Dialog.Description>
          <AIError error={remove.error} />
          <div className="flex justify-end gap-2"><Dialog.Close asChild><Button variant="outline" disabled={remove.isPending}>{t('Cancel')}</Button></Dialog.Close>
            <Button disabled={remove.isPending} onClick={() => remove.mutate()}>{t(remove.isPending ? 'Deleting…' : 'Delete configuration')}</Button></div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  </Card>;
}

export function AISettingsPage() {
  const t = useT(), config = useAIConfig();
  const [selected, setSelected] = useState<AIProviderId>('gemini');
  const [params] = useSearchParams();
  if (config.isPending) return <Loading />;
  if (config.isError) return <ErrorState error={config.error} what="AI settings" onRetry={() => void config.refetch()} />;
  const data = config.data, current = data.providers.find(p => p.provider === selected) ?? data.providers[0];
  return <>
    <PageHead title={t('Configuration')} actions={<Button asChild variant="outline"><Link to="/assessments">{t('Back to assessments')}</Link></Button>} />
    <ContextEditor key={data.context.version} data={data} />
    <div className="grid items-start gap-5 min-[1100px]:grid-cols-[300px_minmax(0,1fr)]">
      <Card title={t('Providers')} aside={data.free_only ? <Tag>{t('Free-only mode')}</Tag> : undefined}>
        <div className="space-y-2 p-3" role="group" aria-label={t('Model providers')}>
          {data.providers.map(p => <button key={p.provider} type="button" aria-pressed={p.provider === current?.provider} onClick={() => setSelected(p.provider)}
            className={'flex w-full items-start gap-3 border p-3 text-left ' + (p.provider === current?.provider ? 'border-input bg-muted' : 'border-transparent hover:bg-muted')}>
            <ProviderIcon provider={p.provider} /><span className="min-w-0 flex-1 space-y-2"><span className="flex min-w-0 items-center justify-between gap-2">
              <span className="min-w-0 truncate text-[14px] font-medium" title={PROVIDER_NAMES[p.provider]}>{PROVIDER_NAMES[p.provider]}</span><span className="shrink-0"><ProviderStatus provider={p} compact /></span></span>
              <span className="block truncate"><LastChecked at={p.checked_at} /></span></span>
          </button>)}
        </div>
      </Card>
      {current && <ProviderEditor key={current.provider} provider={current} freeOnly={data.free_only}
        focusModel={current.provider === 'gemini' && params.get('section') === 'model'} />}
    </div>
    <details className="border bg-card px-5 py-4">
      <summary className="cursor-pointer text-[14px] font-medium">{t('Framework source')}</summary>
      <div className="mt-3 space-y-2 text-[14px]"><p>{data.framework.name} — {t('{n} controls', { n: data.framework.control_count })}</p>
        <p className="text-xs text-muted-foreground">{data.framework.version} / SHA-256 <code>{data.framework.sha256.slice(0, 12)}</code></p>
        <a href={data.framework.source_url} target="_blank" rel="noreferrer" className="text-[14px] text-primary">{t('Open original framework')}</a>
        <p className="text-xs text-muted-foreground">{t('Each assessment saves the framework version and context used. Later edits do not rewrite previous results.')}</p>
      </div>
    </details>
  </>;
}
