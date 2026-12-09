import { useEffect, useState } from 'react';
import { api, can, useMe, usePoll, type Node, type Target } from '../api';
import { Callout, CopyButton, Seg } from '../ui';

type Draft = Target & { name: string; editing?: string };
const blank: Draft = { name: '', kind: 'ssh', host: '', port: 22 };
const defaultPort = { ssh: 22, http: 80, https: 443 } as const;

/** `#node/<name>`: a node's network targets and its SSH key for the devices behind it. */
export function NodeTargets({ name = '' }: { name?: string }) {
  const me = useMe();
  const node = decodeURIComponent(name);
  const [n, error, reload] = usePoll<Node>(`/v1/nodes/${encodeURIComponent(node)}`, 5000);
  const [d, setD] = useState<Draft>(blank);
  const [msg, setMsg] = useState<{ kind: 'bad' | 'ok'; text: string }>();
  const [rotating, setRotating] = useState<string | null>(null);
  const write = can(me, 'nodes:write');

  // a rotation finishes when the agent reports its new key
  useEffect(() => { if (rotating !== null && n?.ssh_key !== rotating) { setRotating(null); setMsg({ kind: 'ok', text: 'New key in place. Install it on the devices; the old key no longer works.' }); } }, [n?.ssh_key, rotating]);

  if (error && !n) return <Callout kind="bad">{error}</Callout>;
  if (!n) return <p className="small">Loading {node}…</p>;

  const path = (t: string) => `/v1/nodes/${encodeURIComponent(node)}/targets/${encodeURIComponent(t)}`;
  const save = async (e: React.FormEvent) => {
    e.preventDefault(); setMsg(undefined);
    try {
      await api(path(d.name), 'PUT', { kind: d.kind, host: d.host.trim(), port: Number(d.port) });
      if (d.editing && d.editing !== d.name) await api(path(d.editing), 'DELETE');
      setMsg({ kind: 'ok', text: `${d.name} saved. The agent gets the new list within seconds.` });
      setD(blank); reload();
    } catch (x) { setMsg({ kind: 'bad', text: (x as Error).message }); }
  };
  const remove = async (t: string) => {
    if (!confirm(`Remove ${t}? Grants for it are revoked and its live sessions end.`)) return;
    try { await api(path(t), 'DELETE'); reload(); } catch (x) { setMsg({ kind: 'bad', text: (x as Error).message }); }
  };
  const rotate = async () => {
    if (!confirm('Rotate the node SSH key? Devices that trust the current key stop accepting it until you install the new one.')) return;
    setMsg(undefined);
    try { await api(`/v1/nodes/${encodeURIComponent(node)}/ssh-key/rotate`, 'POST'); setRotating(n.ssh_key); } catch (x) { setMsg({ kind: 'bad', text: (x as Error).message }); }
  };

  const nets = n.allow_networks;
  const targets = Object.entries(n.targets ?? {});
  const line = n.ssh_key ? `restrict,pty ${n.ssh_key}` : '';
  return (
    <>
      <div className="rise"><h1>{node}: network targets</h1>
        <p className="sub">Devices on this node's network that it proxies to, like its own services: policy, grants, recording and audit all apply.</p></div>
      {nets === null && <div className="mb-4"><Callout kind="warn">This node's agent predates network targets. Update it from <a href="#updates">Agent updates</a> first.</Callout></div>}
      {nets?.length === 0 && <div className="mb-4"><Callout kind="warn">Network targets are off on this node: its agent allows no networks. Reinstall with <code>--allow-network 10.0.0.0/24</code>, or add <code>allow_networks = ["10.0.0.0/24"]</code> to <code>/etc/orbital/config.toml</code> and restart the agent.</Callout></div>}
      <div className="grid gap-4 lg:grid-cols-[1.4fr_1fr]">
        <div className="card rise" style={{ '--i': 1 } as React.CSSProperties}>
          <div className="pad" style={{ paddingBottom: 0 }}>
            <label className="f">Allowed networks <span className="small">(set on the node; the agent refuses anything outside them)</span></label>
            <div className="row">{nets?.length ? nets.map(c => <span key={c} className="chip mono">{c}</span>) : <span className="small">none</span>}</div>
          </div>
          <div className="tablewrap mt-2">
            <table className="t">
              <thead><tr><th>Name</th><th>Kind</th><th>Address</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>
                {targets.map(([t, v]) => (
                  <tr key={t}>
                    <td className="name mono">{t}</td>
                    <td><span className="chip">{v.kind}</span></td>
                    <td className="mono">{v.host}:{v.port}</td>
                    <td>{write && <div className="row" style={{ flexWrap: 'nowrap' }}>
                      <button className="btn sm" onClick={() => setD({ ...v, name: t, editing: t })} aria-label={`Edit ${t}`}>Edit</button>
                      <button className="btn sm danger" onClick={() => remove(t)} aria-label={`Remove ${t}`}>Remove</button>
                    </div>}</td>
                  </tr>
                ))}
                {!targets.length && <tr><td colSpan={4} className="small text-center">No network targets yet.</td></tr>}
              </tbody>
            </table>
          </div>
          {write && !!nets?.length && (
            <form className="pad" onSubmit={save}>
              <label className="f">{d.editing ? `Edit ${d.editing}` : 'Add a target'}</label>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="field"><label className="f" htmlFor="t-name">Name</label>
                  <input id="t-name" className="input mono" required pattern="[a-z0-9_][a-z0-9_\-]*" maxLength={63} placeholder="switch1" value={d.name}
                    onChange={e => setD({ ...d, name: e.target.value.toLowerCase() })} />
                  <div className="hint">Used in policy <code>services</code>{me.apps_domain ? <> and as <span className="mono">{d.name || 'name'}.{me.apps_domain}</span></> : null}.</div></div>
                <div className="field"><label className="f">Kind</label>
                  <Seg label="Kind" value={d.kind} onChange={k => setD({ ...d, kind: k, port: d.port === defaultPort[d.kind] ? defaultPort[k] : d.port })}
                    options={[['ssh', 'SSH'], ['http', 'HTTP'], ['https', 'HTTPS']]} /></div>
                <div className="field"><label className="f" htmlFor="t-host">Host</label>
                  <input id="t-host" className="input mono" required placeholder="10.0.0.5" value={d.host} onChange={e => setD({ ...d, host: e.target.value })} /></div>
                <div className="field"><label className="f" htmlFor="t-port">Port</label>
                  <input id="t-port" className="input mono" type="number" required min={1} max={65535} value={d.port} onChange={e => setD({ ...d, port: Number(e.target.value) })} /></div>
              </div>
              <div className="row">
                <button className="btn primary" disabled={!d.name || !d.host}>{d.editing ? 'Save' : 'Add target'}</button>
                {d.editing && <button type="button" className="btn" onClick={() => setD(blank)}>Cancel</button>}
              </div>
            </form>
          )}
          {msg && <div className="pad" style={{ paddingTop: 0 }}><Callout kind={msg.kind}>{msg.text}</Callout></div>}
        </div>
        <div className="card pad rise" style={{ '--i': 2 } as React.CSSProperties}>
          <label className="f">Node SSH key</label>
          <p className="small">SSH targets accept this key instead of the Orbital CA. The private half was generated on {node} and never leaves it: the agent signs each login.</p>
          {n.ssh_key ? <>
            <div className="codebox mono" style={{ wordBreak: 'break-all' }}><CopyButton text={n.ssh_key} />{n.ssh_key}</div>
            <label className="f mt-3">authorized_keys line</label>
            <div className="codebox mono" style={{ wordBreak: 'break-all' }}><CopyButton text={line} />{line}</div>
            <p className="hint">Append it to <code>~&lt;login&gt;/.ssh/authorized_keys</code> on each device. <code>restrict,pty</code> blocks forwarding; drop it for devices that don't understand options.</p>
            {write && <button className="btn sm danger mt-2" onClick={rotate} disabled={rotating !== null}>{rotating !== null ? 'Rotating…' : 'Rotate key'}</button>}
          </> : <p className="small">The agent has not reported a key yet{nets === null ? ' (it predates node SSH keys)' : ''}.</p>}
          <hr style={{ border: 0, borderTop: '1px solid var(--line)', margin: '16px 0' }} />
          <label className="f">Reaching a target</label>
          <div className="codebox mono">$ orbital ssh admin@{targets.find(([, v]) => v.kind === 'ssh')?.[0] ?? 'switch1'}--{node}{'\n'}$ ssh admin@{targets.find(([, v]) => v.kind === 'ssh')?.[0] ?? 'switch1'}--{node}.orbital</div>
          <p className="hint">Web targets open from <a href={`#request/${encodeURIComponent(node)}`}>Request access</a>{me.apps_domain ? <> or at <span className="mono">https://&lt;name&gt;.{me.apps_domain}</span></> : null}.</p>
        </div>
      </div>
    </>
  );
}
