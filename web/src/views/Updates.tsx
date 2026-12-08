import { useState } from 'react';
import { ago, api, can, useMe, usePoll, type NodeUpdate, type Rollout, type Rollouts } from '../api';
import { Callout, Empty, Labels, Toggle } from '../ui';

const tone: Record<string, string> = { running: 'acc', sent: 'acc', succeeded: 'ok', failed: 'bad', cancelled: 'warn', skipped: 'warn', queued: '' };

export function Updates() {
  const me = useMe();
  const [data, error, reload] = usePoll<Rollouts>('/v1/rollouts', 5000);
  const [labels, setLabels] = useState('');
  const [force, setForce] = useState(false);
  const [note, setNote] = useState<string>();

  const parsed = Object.fromEntries(labels.split(',').map(p => p.trim()).filter(Boolean).map(p => p.split('=').map(s => s.trim())));
  const start = async (e: React.FormEvent) => {
    e.preventDefault();
    const what = labels.trim() ? `every node labelled ${labels}` : 'every node you manage';
    if (!confirm(`Update the agent on ${what}? One node goes first, then 10%, then the rest; the rollout stops at the first failure.`)) return;
    try {
      const r = await api<{ nodes: number; left_out: { node: string; reason: string }[] }>('/v1/rollouts', 'POST', { labels: parsed, force });
      setNote(`Started for ${r.nodes} node${r.nodes === 1 ? '' : 's'}${r.left_out.length ? `; left out: ${r.left_out.map(l => `${l.node} (${l.reason})`).join(', ')}` : ''}.`);
      reload();
    } catch (x) { setNote((x as Error).message); }
  };
  const cancel = async (id: string) => {
    try { await api(`/v1/rollouts/${id}/cancel`, 'POST'); reload(); } catch (x) { alert((x as Error).message); }
  };
  const releases = Object.entries(data?.releases ?? {});

  return (
    <>
      <div className="head rise">
        <div><h1>Agent updates</h1><p className="sub">Roll the agent release bundled with this orchestrator out to nodes. Agents verify the release signature themselves.</p></div>
      </div>
      <div className="grid gap-4 lg:grid-cols-2 mb-4">
        <div className="card pad rise" style={{ '--i': 1 } as React.CSSProperties}>
          <div className="k small">Bundled release</div>
          {releases.length ? releases.map(([arch, v]) => <div key={arch} className="row mt-2"><span className="name">{v}</span><span className="chip">{arch}</span></div>)
            : <p className="small mt-2">No signed agent release found in the agent directory.</p>}
          <div className="k small mt-4">Auto-update</div>
          {data?.auto_update
            ? <div className="row mt-2"><Labels labels={data.auto_update.labels} /><span className="small">between {data.auto_update.hours_utc} UTC</span></div>
            : <p className="small mt-2">Off. Set ORBITAL_AUTO_UPDATE_LABELS to opt nodes in by label.</p>}
        </div>
        {can(me, 'nodes:update') && (
          <form className="card pad rise" style={{ '--i': 2 } as React.CSSProperties} onSubmit={start}>
            <label className="f" htmlFor="sel">Nodes to update</label>
            <input id="sel" className="input mono" placeholder="env=prod,team=web (empty = all)" value={labels} onChange={e => setLabels(e.target.value)} />
            <p className="hint">Nodes carrying all of these labels. Offline nodes and nodes already on the release are left out.</p>
            <div className="row mt-2"><Toggle checked={force} onChange={setForce} label="Reinstall nodes already on this version" /><span className="small">Reinstall nodes already on this version</span></div>
            {note && <p className="hint">{note}</p>}
            <button className="btn primary mt-2" disabled={!releases.length}>Start rollout</button>
          </form>
        )}
      </div>
      {error && <Callout kind="bad">{error}</Callout>}
      {data && !data.rollouts.length && <Empty>No rollouts yet.</Empty>}
      {data?.rollouts.map((r, i) => <RolloutCard key={r.id} r={r} i={i + 3} onCancel={can(me, 'nodes:update') ? cancel : undefined} />)}
    </>
  );
}

function RolloutCard({ r, i, onCancel }: { r: Rollout; i: number; onCancel?: (id: string) => void }) {
  const done = r.nodes.filter(n => n.status === 'succeeded').length;
  return (
    <div className="card rise mb-4" style={{ '--i': i } as React.CSSProperties}>
      <div className="row pad" style={{ paddingBottom: 0 }}>
        <span className={`chip ${tone[r.status]}`}>{r.status}</span>
        {r.selector.node ? <span className="name">{r.selector.node}</span> : <Labels labels={r.selector.labels ?? {}} />}
        <span className="small">{done}/{r.nodes.length} updated · {r.auto ? 'auto-update' : `by ${r.created_by}`} · {ago(r.created_at)}</span>
        <div className="flex-1" />
        {onCancel && r.status === 'running' && <button className="btn sm danger" onClick={() => onCancel(r.id)}>Cancel</button>}
      </div>
      <div className="tablewrap mt-2">
        <table className="t">
          <thead><tr><th>Node</th><th>Wave</th><th>Version</th><th>Status</th></tr></thead>
          <tbody>{r.nodes.map(n => <Row key={n.node} n={n} />)}</tbody>
        </table>
      </div>
    </div>
  );
}

const waves = ['canary', '10%', 'rest'];
const Row = ({ n }: { n: NodeUpdate }) => (
  <tr>
    <td className="name">{n.node}</td>
    <td className="small">{waves[n.wave] ?? n.wave}</td>
    <td className="small mono">{n.from_version ?? '?'} → {n.to_version}</td>
    <td><span className={`chip ${tone[n.status]}`}>{n.status}</span>{n.error && <span className="small"> {n.error}</span>}</td>
  </tr>
);
