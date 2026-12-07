import { useEffect, useRef, useState } from 'react';
import { request } from '../../api/client';
import { ErrorState } from '../../components/states';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Editor, Field, Note } from './shared';
import { SpringProfiles } from './ScanSpringProfiles';
import { gatewayKinds, gatewayPaths, isRepoPath, routingText, validGateways, type Gateway, type ProfilesPreview, type RoutingPreview, type ScanOptions } from './scan-options';

export function ScanOptionsEditor({ sourceId, repo, branch, saved, onApply, onClose }: {
  sourceId: string; repo: string; branch: string; saved?: ScanOptions; onApply: (options: ScanOptions) => void; onClose: () => void;
}) {
  const t = useT();
  const [gateways, setGateways] = useState<Gateway[]>(saved?.gateways ?? []);
  const [profiles, setProfiles] = useState<ScanOptions['profiles']>(saved?.profiles ?? {});
  const [routing, setRouting] = useState(saved?.routingCheck ?? null), [candidates, setCandidates] = useState(saved?.profileCheck ?? null);
  const [pending, setPending] = useState<'routing' | 'profiles' | null>(null), [error, setError] = useState<unknown>(null);
  const active = useRef<AbortController | null>(null);
  useEffect(() => () => active.current?.abort(), []);
  function changeGateways(next: Gateway[]) {
    active.current?.abort();
    setPending(null); setError(null); setRouting(null); setCandidates(null); setGateways(next);
  }
  function updateGateway(index: number, patch: Partial<Gateway>) {
    changeGateways(gateways.map((g, i) => i === index ? { ...g, ...patch } : g));
  }
  async function check(kind: 'routing' | 'profiles') {
    active.current?.abort();
    const operation = new AbortController();
    active.current = operation;
    setError(null); setPending(kind);
    const commit = kind === 'profiles' ? routing?.commit : candidates?.commit;
    if (kind === 'routing') setRouting(null); else setCandidates(null);
    const path = `/sources/code/${encodeURIComponent(sourceId)}/${kind}/preview`;
    const body = { repo, branch, ...(commit && { commit }) };
    try {
      if (kind === 'routing') {
        const { data } = await request<RoutingPreview>('POST', path, { signal: operation.signal, body: { ...body, routing: routingText(gateways) } });
        if (operation.signal.aborted) return;
        if (!/^[a-f0-9]{40}$/.test(data.commit) || (commit && commit !== data.commit)) throw new Error(t('The preview did not match the selected commit.'));
        setRouting(data);
      } else {
        const { data } = await request<ProfilesPreview>('POST', path, { signal: operation.signal, body });
        if (operation.signal.aborted) return;
        if (!/^[a-f0-9]{40}$/.test(data.commit) || (commit && commit !== data.commit)) throw new Error(t('The preview did not match the selected commit.'));
        setCandidates(data);
      }
    } catch (e) { if (!operation.signal.aborted) setError(e); }
    finally { if (!operation.signal.aborted) setPending(null); }
  }
  const hasRouting = gateways.length > 0;
  const routingReady = !hasRouting || (routing && routing.gateways.some(g => g.files.length > 0)
    && routing.gateways.length === gateways.length && (!routing.problems.length || routing.gateways.some(g => g.unmatched.length > 0)));
  const validProfiles = Object.values(profiles).every(ordered => ordered.length > 0);
  return <Editor title="Scan options" onClose={onClose}>
    <div className="grid gap-5">
      <div className="flex flex-wrap items-center gap-x-3 text-sm"><strong>{repo}</strong><code className="text-muted-foreground">{branch}</code></div>
      <section className="grid gap-3 border-t pt-4" aria-label={t('Gateway configuration')}>
        <div className="flex flex-wrap items-center justify-between gap-2"><h3 className="font-semibold">{t('Gateway configuration')}</h3>
          <Button variant="outline" size="sm" disabled={gateways.length >= 50}
            onClick={() => changeGateways([...gateways, { name: '', kind: 'nginx', env: '', paths: '' }])}>{t('Add gateway')}</Button></div>
        {hasRouting && <p className="text-sm text-muted-foreground">{t('These gateways replace sade-routing.yml for this scan.')}</p>}
        {gateways.map((gateway, i) => <fieldset key={i} className="grid gap-3 rounded border p-3">
          <legend className="px-1 text-sm font-medium">{t('Gateway {n}', { n: i + 1 })}</legend>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Gateway name"><Input maxLength={100} value={gateway.name} onChange={e => updateGateway(i, { name: e.target.value })} /></Field>
            <Field label="Gateway type"><select className="h-9 rounded border bg-card px-2" value={gateway.kind} onChange={e => updateGateway(i, { kind: e.target.value })}>
              {Object.entries(gatewayKinds).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></Field></div>
          <Field label="Repository paths or globs (one per line)"><textarea className="min-h-16 rounded border bg-background px-3 py-2 font-mono text-sm" rows={2} placeholder="infra/gateway/*.conf"
            value={gateway.paths} onChange={e => updateGateway(i, { paths: e.target.value })} /></Field>
          {gatewayPaths(gateway).some(path => !isRepoPath(path)) && <p role="alert" className="text-sm text-danger">{t('Use a path from the repository root without a URL or parent directory.')}</p>}
          <div className="flex items-end justify-between gap-3"><Field label="Gateway environment (optional)"><Input value={gateway.env} onChange={e => updateGateway(i, { env: e.target.value })} /></Field>
            <Button variant="ghost" size="sm" onClick={() => changeGateways(gateways.filter((_, n) => n !== i))}>{t('Remove gateway')}</Button></div>
        </fieldset>)}
        {hasRouting && <Button className="justify-self-start" size="sm" variant="outline" disabled={!!pending || !validGateways(gateways)} onClick={() => void check('routing')}>
          {t(pending === 'routing' ? 'Checking files…' : 'Check configuration files')}</Button>}
        {routing && <div className="grid gap-2 text-sm" aria-live="polite">
          <p className="[overflow-wrap:anywhere] text-muted-foreground">{t('Checked commit')} <code>{routing.commit}</code></p>
          {routing.gateways.map((g, i) => <div key={i} className="rounded bg-sunk p-3"><strong>{g.name}</strong>
            <div>{t('Matched files')} ({g.files.length})</div><ul className="max-h-40 overflow-y-auto [overflow-wrap:anywhere] font-mono text-xs">{g.files.map(file => <li key={file}>{file}</li>)}</ul>
            {g.unmatched.length > 0 && <><div className="mt-2 text-amber">{t('Unmatched patterns')}</div>
              <ul className="[overflow-wrap:anywhere] font-mono text-xs">{g.unmatched.map(pattern => <li key={pattern}>{pattern}</li>)}</ul></>}</div>)}
          {routing.tree_truncated && <Note>{t('Only part of the repository tree was available.')}</Note>}
          {routing.problems.length > 0 && !routing.gateways.length && <Note error>{routing.problems.join('\n')}</Note>}
        </div>}
      </section>
      <section className="grid gap-3 border-t pt-4" aria-label={t('Spring profiles')}>
        <div className="flex flex-wrap items-center justify-between gap-2"><h3 className="font-semibold">{t('Spring profiles')}</h3>
          <Button variant="outline" size="sm" disabled={!!pending} onClick={() => void check('profiles')}>{t(pending === 'profiles' ? 'Finding profiles…' : 'Find Spring profiles')}</Button></div>
        <p className="text-sm text-muted-foreground">{t('Candidates come from the application repository. Enter profiles from a separate configuration repository manually.')}</p>
        {candidates && <div className="grid gap-1 text-sm" aria-live="polite"><p className="[overflow-wrap:anywhere] text-muted-foreground">{t('Checked commit')} <code>{candidates.commit}</code></p>
          {!candidates.services.length && <p>{t('No Spring service candidates found.')}</p>}
          {(candidates.partial || candidates.tree_truncated) && <Note>{t('Profile candidates cover only part of the repository.')}</Note>}</div>}
        <SpringProfiles preview={candidates} profiles={profiles} onChange={setProfiles} />
      </section>
      {error != null && <ErrorState error={error} what="scan options" flush />}
      <div className="flex justify-end gap-2 border-t pt-4"><Button variant="outline" onClick={onClose}>{t('Cancel')}</Button>
        <Button disabled={!!pending || !routingReady || !validProfiles} onClick={() => onApply({ branch, gateways, profiles, routingCheck: routing, profileCheck: candidates })}>{t('Apply options')}</Button></div>
    </div>
  </Editor>;
}
