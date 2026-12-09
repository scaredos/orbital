import { useEffect, useState } from 'react';
import { ago, api, isSsh, stepUp, useMe, usePoll, type Grant, type Node } from '../api';
import { Callout, Toggle } from '../ui';

const DRAFT = 'orbital-request-draft';
type Draft = { node: string; service: string; login: string; reason: string; emergency: boolean };

export const usable = (g: Grant) => g.status === 'approved' && !!g.expires_at && new Date(g.expires_at) > new Date();

/** Hands the browser to the app if the user holds a usable grant; otherwise says which grant to ask for. */
export async function openApp(label: string): Promise<{ node: string; service: string } | undefined> {
  const r = await api<{ url?: string; node: string; service: string }>('/v1/apps/open', 'POST', { app: label });
  if (r.url) { location.replace(r.url); return undefined; }
  return r;
}

/** `#app/<label>`: where an app host sends a browser without an app session. */
export function OpenApp({ label = '' }: { label?: string }) {
  const [need, setNeed] = useState<{ node: string; service: string }>();
  const [error, setError] = useState('');
  useEffect(() => { openApp(label).then(setNeed, x => setError((x as Error).message)); }, [label]);
  if (error) return <Callout kind="bad">Cannot open {label}: {error}</Callout>;
  if (!need) return <p className="small">Opening {label}…</p>;
  return <Request node={need.node} service={need.service} app={label} />;
}

export function Request({ node: preset, service: presetSvc, app }: { node?: string; service?: string; app?: string }) {
  const me = useMe();
  const [nodes] = usePoll<Node[]>('/v1/nodes', 0);
  const [grants, , reloadGrants] = usePoll<Grant[]>('/v1/grants', 5000);
  // survives the step-up round trip to the IdP
  const [d, setD] = useState<Draft>(() => {
    try { const s = sessionStorage.getItem(DRAFT); if (s) { sessionStorage.removeItem(DRAFT); return JSON.parse(s); } } catch { /* ignore */ }
    return { node: preset ? decodeURIComponent(preset) : '', service: presetSvc ? decodeURIComponent(presetSvc) : 'ssh', login: me.username, reason: '', emergency: false };
  });
  const [grant, setGrant] = useState<Grant>();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const online = (nodes ?? []).filter(n => n.online);
  const target = online.find(n => n.name === d.node);
  useEffect(() => { if (!d.node && online[0]) setD(x => ({ ...x, node: online[0].name })); }, [online, d.node]);
  // never send a service the dropdown isn't showing: fall back to ssh, else the node's first service
  const options: [string, string][] = target
    ? [...Object.entries(target.services).map(([s, p]): [string, string] => [s, `${s} :${p}`]),
       ...Object.entries(target.targets ?? {}).filter(([s]) => !(s in target.services)).map(([s, t]): [string, string] => [s, `${s} → ${t.host}:${t.port}`])]
    : [['ssh', 'ssh :22']];
  const svcs = options.map(o => o[0]);
  const service = svcs.includes(d.service) ? d.service : svcs.includes('ssh') ? 'ssh' : svcs[0] ?? 'ssh';

  // pending grant: poll until someone decides
  useEffect(() => {
    if (grant?.status !== 'pending') return;
    const t = setInterval(() => api<Grant>(`/v1/grants/${grant.id}`).then(setGrant, () => {}), 2000);
    return () => clearInterval(t);
  }, [grant]);

  const set = (p: Partial<Draft>) => setD(x => ({ ...x, ...p }));
  const ssh = isSsh(target, service);
  const grantSsh = (g: Grant) => isSsh(nodes?.find(n => n.name === g.node_name), g.service);
  const go = (g: Grant) => {
    if (grantSsh(g)) location.hash = `terminal/${g.id}`;
    else openApp(app ?? `${g.service}--${g.node_name}`).catch(x => setError((x as Error).message));
  };

  // an approval arriving while the app waits opens it
  useEffect(() => { if (app && grant && usable(grant)) go(grant); }, [grant?.status]); // eslint-disable-line react-hooks/exhaustive-deps
  const reasonLen = d.reason.trim().length;

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (d.emergency && !me.fresh) {
      try { sessionStorage.setItem(DRAFT, JSON.stringify(d)); } catch { /* ignore */ }
      return stepUp();
    }
    setBusy(true); setError(''); setGrant(undefined);
    try {
      const g = await api<Grant>('/v1/grants', 'POST', { node: d.node, service, login: ssh ? d.login : undefined, reason: d.reason.trim(), emergency: d.emergency });
      setGrant(g); reloadGrants();
      if (usable(g) && (ssh || me.apps_domain)) go(g);
    } catch (x) { setError((x as Error).message); }
    setBusy(false);
  };

  return (
    <>
      <div className="rise"><h1>{app ? `Open ${app}` : 'Request access'}</h1><p className="sub">Every session needs a reason. Some rules also need an approver.</p></div>
      {app && <div className="mb-4"><Callout kind="warn"><b className="mono">{app}.{me.apps_domain}</b> is protected by Orbital. Say why you need it; every request is logged.</Callout></div>}
      <div className="grid gap-4 lg:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)]">
        <form className="card pad rise" style={{ '--i': 1 } as React.CSSProperties} onSubmit={submit}>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="field"><label className="f" htmlFor="r-node">Node</label>
              <select id="r-node" className="input" disabled={!!app} value={d.node} onChange={e => set({ node: e.target.value, service: 'ssh' })}>
                {!online.length && <option value="">No online nodes</option>}
                {online.map(n => <option key={n.name}>{n.name}</option>)}
              </select></div>
            <div className="field"><label className="f" htmlFor="r-svc">Service</label>
              <select id="r-svc" className="input" disabled={!!app} value={service} onChange={e => { set({ service: e.target.value }); setError(''); }}>
                {options.map(([s, t]) => <option key={s} value={s}>{t}</option>)}
              </select>
              {!ssh && <div className="hint">{me.apps_domain
                ? <>Web apps open at <span className="mono">https://{service}.{me.apps_domain}</span></>
                : <>Only SSH can be opened here: HTTPS apps need <code>ORBITAL_APPS_DOMAIN</code> set on the orchestrator.</>}</div>}
            </div>
            {ssh && <div className="field"><label className="f" htmlFor="r-login">Login as</label>
              <input id="r-login" className="input mono" value={d.login} onChange={e => set({ login: e.target.value })} />
              <div className="hint">Must be listed in a rule's logins. root only if a rule names it.</div></div>}
          </div>
          <div className="field"><label className="f" htmlFor="reason">Reason <span style={{ color: 'var(--bad)' }}>*</span></label>
            <textarea id="reason" className="input" required minLength={10} maxLength={1000} value={d.reason} onChange={e => set({ reason: e.target.value })}
              placeholder="e.g. INC-2291: replication lag on db-prod-01, need to inspect pg_stat_replication" />
            <div className="hint">{reasonLen}/10 characters minimum · stored in the audit log and shown to approvers</div></div>
          <div className="row field" style={{ justifyContent: 'space-between', padding: '12px 14px', border: '1px solid var(--line)', borderRadius: 10, flexWrap: 'nowrap' }}>
            <div><div className="name">Break-glass</div><div className="small">Self-approve now, if a rule allows emergency access. Sends a high-severity alert and flags the session for review.</div></div>
            <Toggle checked={d.emergency} onChange={v => set({ emergency: v })} label="Break-glass emergency access" />
          </div>
          {d.emergency && <div className="field"><Callout kind="bad"><b>Emergency access.</b> {me.fresh ? 'Security gets paged and the session is marked for review.' : "You'll be asked to re-authenticate with SSO first. Security gets paged and the session is marked for review."}</Callout></div>}
          {error && <div className="field"><Callout kind="bad">{error}</Callout></div>}
          {grant?.status === 'pending' && <div className="field" role="status"><Callout kind="warn">Waiting for an approver. Rule requires approval; this page updates when someone decides.</Callout></div>}
          {grant && usable(grant) && <div className="field"><Callout kind="ok">Approved until {new Date(grant.expires_at!).toLocaleTimeString()}. <a href="#" onClick={e => { e.preventDefault(); go(grant); }}>{grantSsh(grant) ? 'Open terminal' : 'Open app'}</a></Callout></div>}
          {grant && (grant.status === 'denied' || grant.status === 'revoked') && <div className="field"><Callout kind="bad">Request {grant.status}.</Callout></div>}
          <div className="row">
            <button className={`btn ${d.emergency ? 'danger solid' : 'primary'}`} disabled={busy || reasonLen < 10 || !d.node}>
              {d.emergency ? (me.fresh ? 'Break glass & connect' : 'Re-authenticate & break glass') : 'Request access'}
            </button>
            <span className="small">{ssh ? (service === 'ssh' ? 'Recorded session · SSH CA cert valid 5 min' : 'Recorded session · signed in with the node SSH key') : 'Every request is logged · identity passed to the app as a signed JWT'}</span>
          </div>
        </form>
        <div className="card pad rise" style={{ '--i': 2 } as React.CSSProperties}>
          <label className="f">Or from your terminal</label>
          <div className="codebox mono">$ ssh {d.login || me.username}@{ssh && service !== 'ssh' ? `${service}--` : ''}{d.node || 'node'}.orbital{'\n'}
            <span style={{ color: '#6b739a' }}>orbital: reason for access?</span> {d.reason.slice(0, 40) || 'INC-2291 replication lag'}{'\n'}
            <span style={{ color: '#34d399' }}>orbital: grant approved</span>
          </div>
          <p className="hint">Run <code>orbital setup</code> once and plain <code>ssh</code>, <code>scp</code>, <code>rsync</code> and VS Code Remote-SSH all go through Orbital.</p>
          <hr style={{ border: 0, borderTop: '1px solid var(--line)', margin: '16px 0' }} />
          <label className="f">My recent grants</label>
          <div>
            {(grants ?? []).slice(0, 8).map(g => (
              <div className="ev" key={g.id}>
                <time>{ago(g.created_at)}</time>
                <div>
                  <b>{g.node_name}</b> · {g.service} as {g.login}{' '}
                  <span className={`chip ${usable(g) ? 'ok' : g.status === 'pending' ? 'warn' : g.status === 'approved' ? '' : 'bad'}`}>{usable(g) ? 'active' : g.status === 'approved' ? 'expired' : g.status}</span>
                  {g.emergency && <> <span className="chip bad">break-glass</span></>}
                  <div className="small">"{g.reason}"</div>
                  {usable(g) && (grantSsh(g) || me.apps_domain) && <a className="small" href="#" onClick={e => { e.preventDefault(); go(g); }}>{grantSsh(g) ? 'Open terminal' : 'Open app'}</a>}
                </div>
              </div>
            ))}
            {grants && !grants.length && <div className="small">No grants yet.</div>}
          </div>
        </div>
      </div>
    </>
  );
}
