import { useState } from 'react';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Field } from './shared';
import { profileName, type ProfilesPreview } from './scan-options';

type Service = ProfilesPreview['services'][number];
function ProfileOrder({ names, candidates, onChange }: {
  names: string[]; candidates: Service[]; onChange: (names: string[]) => void;
}) {
  const t = useT(), [name, setName] = useState('');
  const choices = new Map<string, Set<string>>();
  for (const group of candidates) for (const profile of group.profiles) {
    const files = choices.get(profile.name) ?? new Set();
    profile.sources.forEach(file => files.add(file));
    choices.set(profile.name, files);
  }
  function move(index: number, difference: number) {
    const ordered = [...names];
    [ordered[index], ordered[index + difference]] = [ordered[index + difference], ordered[index]];
    onChange(ordered);
  }
  const typed = name.trim(), canAdd = names.length < 20 && profileName.test(typed) && !names.includes(typed);
  return <div className="grid gap-3">
    {names.length > 0 && <ol aria-label={t('Activation order')} className="grid gap-1">{names.map((item, i) =>
      <li key={item} className="flex items-center gap-2 rounded border px-2 py-1 text-sm">
        <span className="text-muted-foreground">{i + 1}</span><code className="mr-auto [overflow-wrap:anywhere]">{item}</code>
        <Button size="xs" variant="ghost" disabled={i === 0} aria-label={t('Move {name} earlier', { name: item })} onClick={() => move(i, -1)}>↑</Button>
        <Button size="xs" variant="ghost" disabled={i === names.length - 1} aria-label={t('Move {name} later', { name: item })} onClick={() => move(i, 1)}>↓</Button>
        <Button size="xs" variant="ghost" aria-label={t('Remove {name}', { name: item })} onClick={() => onChange(names.filter(n => n !== item))}>{t('Remove')}</Button>
      </li>)}</ol>}
    {choices.size > 0 && <div className="flex flex-wrap gap-1.5">{[...choices].map(([profile, sources]) =>
      <Button key={profile} size="xs" variant="outline" disabled={names.includes(profile) || names.length >= 20}
        title={[...sources].join('\n')} onClick={() => onChange([...names, profile])}>{profile}</Button>)}</div>}
    <div className="flex items-end gap-2"><div className="flex-1"><Field label="Profile name"><Input value={name} onChange={e => setName(e.target.value)} /></Field></div>
      <Button variant="outline" disabled={!canAdd} onClick={() => { onChange([...names, typed]); setName(''); }}>{t('Add profile')}</Button></div>
  </div>;
}

export function SpringProfiles({ preview, profiles, onChange }: {
  preview: ProfilesPreview | null; profiles: Record<string, string[]>; onChange: (profiles: Record<string, string[]>) => void;
}) {
  const t = useT(), [serviceInput, setServiceInput] = useState('');
  const services = [...new Set([...(preview?.services.flatMap(s => s.service ? [s.service] : []) ?? []), ...Object.keys(profiles)])];
  const name = serviceInput.trim();
  return <>
    {preview?.services.filter(candidate => !candidate.service).map((candidate, i) => <div key={i} className="grid gap-1 rounded border p-3 text-sm">
      <strong>{t('Unknown service')} <code className="ml-1">{candidate.module}</code></strong>
      {candidate.profiles.map(profile => <div key={profile.name} className="[overflow-wrap:anywhere]"><code>{profile.name}</code>
        <span className="ml-2 font-mono text-xs text-muted-foreground">{profile.sources.join(', ')}</span></div>)}
      <p className="text-xs text-muted-foreground">{t('Enter the service name to set its profiles.')}</p>
    </div>)}
    {services.map(service => {
      const manual = Object.hasOwn(profiles, service);
      const candidates = preview?.services.filter(s => s.service === service) ?? [];
      return <div key={service} className="grid gap-2 rounded border p-3">
        <div className="flex flex-wrap items-center justify-between gap-2"><div><strong className="[overflow-wrap:anywhere] text-sm">{service}</strong>
          {candidates.length > 0 && <div className="font-mono text-xs text-muted-foreground">{candidates.map(s => s.module).join(', ')}</div>}</div>
          <select aria-label={t('Profile selection for {name}', { name: service })} className="rounded border bg-card px-2 py-1 text-sm" value={manual ? 'manual' : 'auto'}
            onChange={e => { const next = { ...profiles }; if (e.target.value === 'manual') next[service] = []; else delete next[service]; onChange(next); }}>
            <option value="auto">{t('Automatic')}</option><option value="manual">{t('Manual')}</option>
          </select></div>
        {manual && preview && !candidates.length && <p className="text-xs text-muted-foreground">{t('This service was not found among the profile candidates. Check the scan result for its applied profiles.')}</p>}
        {manual && <ProfileOrder names={profiles[service]} candidates={candidates} onChange={ordered => onChange({ ...profiles, [service]: ordered })} />}
      </div>;
    })}
    <div className="flex items-end gap-2"><div className="flex-1"><Field label="Service name"><Input value={serviceInput} onChange={e => setServiceInput(e.target.value)} /></Field></div>
      <Button variant="outline" disabled={!profileName.test(name) || Object.hasOwn(profiles, name) || Object.keys(profiles).length >= 200}
        onClick={() => { onChange({ ...profiles, [name]: [] }); setServiceInput(''); }}>{t('Set service profiles')}</Button></div>
  </>;
}
