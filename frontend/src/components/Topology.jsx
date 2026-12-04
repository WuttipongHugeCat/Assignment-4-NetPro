import React, { useEffect, useRef, useState } from 'react';
import cytoscape from 'cytoscape';
import { Radar, Power, PowerOff, ShieldAlert, Check, Activity } from 'lucide-react';
import { api } from '../utils/api';
import { showToast } from './Toast';

const NODE_BORDER = { ONLINE: '#16a34a', ERROR: '#dc2626', OFFLINE: '#9ca3af', UNKNOWN: '#9ca3af' };

export default function Topology() {
  const cyRef = useRef(null);
  const containerRef = useRef(null);
  const [data, setData] = useState({ devices: [], topo: { nodes: [], links: [] }, ifs: {} });
  
  const [selectedNode, setSelectedNode] = useState(null);
  const [isDetailModalOpen, setIsDetailModalOpen] = useState(false);
  
  const [hoverInfo, setHoverInfo] = useState(null);
  
  const [loading, setLoading] = useState(false);
  
  // For Quick Config
  const [previewJob, setPreviewJob] = useState(null);
  const [applying, setApplying] = useState(false);
  const [configResult, setConfigResult] = useState(null);

  // For Ping
  const [pingTarget, setPingTarget] = useState('');
  const [pingResult, setPingResult] = useState(null);
  const [pinging, setPinging] = useState(false);

  const loadData = async () => {
    try {
      const devices = await api('/devices');
      const topo = await api('/topology');
      const ifs = {};
      await Promise.all(devices.map(async d => {
        ifs[d.name] = await api(`/devices/${d.id}/interfaces`);
      }));
      setData({ devices, topo, ifs });
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  useEffect(() => {
    if (!containerRef.current || !data.topo.nodes.length) return;

    const els = [
      ...data.topo.nodes.map(n => ({
        data: {
          id: n.id,
          label: n.label + (n.external ? '\n(not in inventory)' : '\n' + (n.status)),
          status: n.status,
          external: n.external ? 1 : 0
        }
      })),
      ...data.topo.links.map((l, i) => ({
        data: {
          id: 'e' + i,
          source: l.source,
          target: l.target,
          label: `${l.source_interface} \u2013 ${l.target_interface}\n${l.discovery_protocol}`,
          status: l.status
        }
      }))
    ];

    if (cyRef.current) cyRef.current.destroy();

    cyRef.current = cytoscape({
      container: containerRef.current,
      elements: els,
      layout: { name: 'circle', padding: 60 },
      minZoom: 0.4,
      maxZoom: 2.5,
      style: [
        {
          selector: 'node',
          style: {
            shape: 'round-rectangle', width: 96, height: 56, 'background-color': '#fff',
            'border-width': 2,
            'border-color': e => NODE_BORDER[e.data('status')] || '#9ca3af',
            'border-style': e => e.data('external') ? 'dashed' : 'solid',
            label: 'data(label)', 'text-wrap': 'wrap', 'text-valign': 'center',
            'font-size': 11, color: '#334155', 'font-family': 'Inter'
          }
        },
        { selector: 'node:selected', style: { 'border-width': 4, 'background-color': '#f1f5f9' } },
        {
          selector: 'edge',
          style: {
            width: 2, 'line-color': '#475569', label: 'data(label)', 'font-size': 9,
            color: '#64748b', 'text-wrap': 'wrap', 'text-background-color': '#fff',
            'text-background-opacity': 1, 'text-background-padding': 2, 'curve-style': 'bezier'
          }
        },
        { selector: 'edge[status="DOWN"]', style: { 'line-color': '#dc2626', 'line-style': 'dashed' } },
        { selector: 'edge[status="PARTIAL DISCOVERY"]', style: { 'line-color': '#94a3b8', 'line-style': 'dotted' } },
        { selector: 'edge[status="UNKNOWN"]', style: { 'line-color': '#cbd5e1' } }
      ]
    });

    cyRef.current.on('tap', 'node', e => {
      setSelectedNode(e.target.id());
      setIsDetailModalOpen(true);
    });

    cyRef.current.on('mouseover', 'node', e => {
      const node = e.target;
      const id = node.id();
      // Only show hover for internal devices
      const isExternal = node.data('external');
      if (isExternal) return;
      
      const evt = e.originalEvent;
      setHoverInfo({
        id,
        x: evt.clientX,
        y: evt.clientY
      });
    });

    cyRef.current.on('mouseout', 'node', () => {
      setHoverInfo(null);
    });
    
    // Also remove hover when zooming/panning
    cyRef.current.on('zoom pan', () => {
      setHoverInfo(null);
    });

    return () => {
      if (cyRef.current) cyRef.current.destroy();
    };
  }, [data]);

  const discover = async () => {
    setLoading(true);
    try {
      await api('/discovery', {});
      await loadData();
    } catch (e) {
      console.error(e);
    }
    setLoading(false);
  };

  const handleQuickConfig = async (intent, device, iface) => {
    const req = { intent, targets: [{ device, params: { interface: iface } }], force: false };
    try {
      const res = await api('/configuration/preview', req);
      setPreviewJob({ job_id: res.job_id, plan: res.plan, req });
    } catch (e) {
      showToast(e.message, 'error');
    }
  };

  const confirmApplyJob = async () => {
    if (!previewJob) return;
    setApplying(true);
    try {
      const res = await api('/configuration/apply', { job_id: previewJob.job_id, confirmed: true, typed: 'CONFIRM' });
      setConfigResult(res);
      setPreviewJob(null);
      await loadData(); // refresh topology after apply
      showToast('Configuration applied', 'success');
    } catch (e) {
      showToast(e.message, 'error');
    }
    setApplying(false);
  };

  // --- Render Hover Tooltip ---
  const renderHover = () => {
    if (!hoverInfo) return null;
    const { id, x, y } = hoverInfo;
    const ifs = data.ifs[id] || [];
    
    const upIfs = ifs.filter(i => i.oper === 'UP');
    const downIfs = ifs.filter(i => i.oper !== 'UP');

    return (
      <div 
        className="fixed z-50 bg-base-100 shadow-xl border border-base-300 rounded-box p-3 text-sm pointer-events-none w-64"
        style={{ left: x + 15, top: y + 15 }}
      >
        <div className="font-bold text-base border-b border-base-200 pb-1 mb-2">{id}</div>
        <div className="flex flex-col gap-1">
          <div><span className="font-semibold">Total Interfaces:</span> {ifs.length}</div>
          {ifs.length > 0 && (
            <div className="mt-1">
              <div className="text-success font-semibold mb-1">
                <span className="inline-block w-2 h-2 rounded-full bg-success mr-1"></span>
                UP ({upIfs.length})
              </div>
              <div className="text-xs text-base-content/70 flex flex-wrap gap-1">
                {upIfs.length > 0 ? upIfs.map(i => (
                  <span key={i.name} className="bg-base-200 px-1.5 py-0.5 rounded border border-base-300">
                    {i.name.replace('GigabitEthernet', 'Gi').replace('FastEthernet', 'Fa')}
                  </span>
                )) : <span>None</span>}
              </div>
            </div>
          )}
        </div>
      </div>
    );
  };

  // --- Render Detail Modal ---
  const renderDetailModal = () => {
    if (!selectedNode || !isDetailModalOpen) return null;

    const formatPrefix = (p) => {
      if (p === null || p === undefined) return null;
      let num = parseInt(p, 10);
      if (num === 240) num = 24;
      return (num >= 1 && num <= 32) ? num : null;
    };
    
    const n = data.topo.nodes.find(x => x.id === selectedNode);
    if (!n) return null;

    if (n.external) {
      return (
        <dialog className="modal modal-open">
          <div className="modal-box">
            <h3 className="font-semibold text-lg border-b pb-2">{n.label}</h3>
            <p className="py-4">Seen by CDP/LLDP but not in your inventory. Add it under Devices to manage it.</p>
            <div className="modal-action">
              <button className="btn btn-sm" onClick={() => setIsDetailModalOpen(false)}>Close</button>
            </div>
          </div>
          <div className="modal-backdrop" onClick={() => setIsDetailModalOpen(false)}></div>
        </dialog>
      );
    }

    const d = data.devices.find(x => x.name === selectedNode);
    const ifs = data.ifs[selectedNode] || [];
    if (!d) return null;

    const handlePing = async () => {
      if (!pingTarget.trim()) return;
      setPinging(true);
      setPingResult(null);
      try {
        const res = await api(`/devices/${d.id}/ping`, { target: pingTarget.trim() });
        setPingResult(res);
      } catch (e) {
        setPingResult({ error: e.message });
      }
      setPinging(false);
    };

    const dot = v => (
      <span>
        <span className={`inline-block w-2 h-2 rounded-full ${v === 'UP' ? 'bg-success' : 'bg-error'} mr-1`}></span>
        {v}
      </span>
    );

    return (
      <dialog className="modal modal-open">
        <div className="modal-box w-11/12 max-w-4xl">
          <div className="flex items-start justify-between mb-4">
            <div>
              <h3 className="font-semibold text-xl">{d.hostname || d.name}</h3>
              <div className="text-base-content/60 mono flex items-center gap-2 mt-0.5">
                <span>{d.mgmt_ip}</span>
                <span className="badge badge-info badge-xs font-semibold">{d.conn_type || 'SSH'}</span>
              </div>
            </div>
            <span className={`badge badge-sm badge-${{ONLINE:'success', READY:'success', ERROR:'error', OFFLINE:'ghost', INITIALIZING:'warning', DISCOVERING:'warning'}[d.state] || 'ghost'}`}>{d.state}</span>
          </div>
          
          <div className="text-xs text-base-content/60 mb-4">{d.version || d.platform}</div>
          
          <h4 className="font-semibold mb-2">Interfaces</h4>
          {ifs.length ? (
            <div className="overflow-x-auto bg-base-200 rounded-box border border-base-300">
              <table className="table table-sm">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>IP</th>
                    <th>Admin</th>
                    <th>Oper</th>
                    <th>Proto</th>
                    <th className="text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {ifs.map(i => (
                    <tr key={i.name}>
                      <td className="mono">{i.name.replace('GigabitEthernet', 'Gi').replace('FastEthernet', 'Fa')}</td>
                      <td className="mono">
                        {i.ip ? (
                          formatPrefix(i.prefix) !== null ? `${i.ip}/${formatPrefix(i.prefix)}` : i.ip
                        ) : <span className="text-base-content/40">unassigned</span>}
                        {!!i.mismatch && (
                          <div className="text-warning text-[11px]" title="Inventory differs from device">
                            Device reports {i.actual_ip}{formatPrefix(i.actual_prefix) !== null ? `/${formatPrefix(i.actual_prefix)}` : ''}
                          </div>
                        )}
                      </td>
                      <td>{dot(i.admin)}</td>
                      <td>{dot(i.oper)}</td>
                      <td>{dot(i.proto)}</td>
                      <td className="text-right">
                        <button 
                          className="btn btn-ghost btn-xs text-success" 
                          title="Enable (no shutdown)" 
                          onClick={() => handleQuickConfig('interface_no_shutdown', selectedNode, i.name)}
                        >
                          <Power className="w-3 h-3" /> Enable
                        </button>
                        <button 
                          className="btn btn-ghost btn-xs text-error" 
                          title="Disable (shutdown)" 
                          onClick={() => handleQuickConfig('interface_shutdown', selectedNode, i.name)}
                        >
                          <PowerOff className="w-3 h-3" /> Disable
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="text-base-content/60">No interface data yet. Run discovery.</p>
          )}

          <h4 className="font-semibold mt-4 mb-2">Ping Test</h4>
          <div className="flex gap-2 items-center">
            <input
              type="text"
              className="input input-bordered input-sm mono flex-1"
              placeholder="Target IP (e.g. 10.0.12.2)"
              value={pingTarget}
              onChange={e => { setPingTarget(e.target.value); setPingResult(null); }}
              onKeyDown={e => e.key === 'Enter' && handlePing()}
            />
            <button
              className="btn btn-sm btn-neutral"
              onClick={handlePing}
              disabled={pinging || !pingTarget.trim() || d.state === 'OFFLINE'}
            >
              {pinging ? <span className="loading loading-spinner loading-xs"></span> : <Activity className="w-4 h-4" />}
              Ping
            </button>
          </div>
          {pingResult && (
            <div className={`mt-2 rounded-lg p-3 text-sm font-mono ${
              pingResult.error ? 'bg-error/10 text-error border border-error/30' :
              pingResult.success_rate === 100 ? 'bg-success/10 text-success border border-success/30' :
              pingResult.success_rate > 0 ? 'bg-warning/10 text-warning border border-warning/30' :
              'bg-error/10 text-error border border-error/30'
            }`}>
              {pingResult.error ? (
                <span>Error: {pingResult.error}</span>
              ) : (
                <div className="flex flex-col gap-1">
                  <div className="flex items-center gap-2">
                    <span className={`inline-block w-2 h-2 rounded-full ${
                      pingResult.success_rate === 100 ? 'bg-success' :
                      pingResult.success_rate > 0 ? 'bg-warning' : 'bg-error'
                    }`}></span>
                    <span className="font-semibold">
                      {pingResult.success_rate === 100 ? 'Reachable' :
                       pingResult.success_rate > 0 ? 'Partial loss' : 'Unreachable'}
                    </span>
                    <span className="text-base-content/60 text-xs">
                      {pingResult.received}/{pingResult.sent} packets ({pingResult.success_rate}%)
                    </span>
                  </div>
                </div>
              )}
            </div>
          )}

          <div className="modal-action">
            <button className="btn btn-sm" onClick={() => { setIsDetailModalOpen(false); setPingResult(null); setPingTarget(''); }}>Close</button>
          </div>
        </div>
        <div className="modal-backdrop" onClick={() => setIsDetailModalOpen(false)}></div>
      </dialog>
    );
  };

  // --- Render Preview Job Modal ---
  const renderPreviewModal = () => {
    if (!previewJob) return null;
    const { plan, req } = previewJob;
    const hasForceableBlock = plan.blocks.some(b => b.includes('override requires Advanced/Force'));

    const handleForceApply = async () => {
      setApplying(true);
      try {
        const forceReq = { ...req, force: true };
        const res = await api('/configuration/preview', forceReq);
        if (res.job_id) {
          // If forced preview creates a job, apply it
          const applyRes = await api('/configuration/apply', { job_id: res.job_id, confirmed: true, typed: 'CONFIRM' });
          setConfigResult(applyRes);
          setPreviewJob(null);
          await loadData();
          showToast('Configuration applied (Forced)', 'success');
        } else {
          // If still blocked, update preview state to show remaining blocks
          setPreviewJob({ job_id: null, plan: res.plan, req: forceReq });
          showToast('Still blocked by other issues', 'error');
        }
      } catch (e) {
        showToast(e.message, 'error');
      }
      setApplying(false);
    };

    return (
      <dialog className="modal modal-open" style={{ zIndex: 1000 }}>
        <div className="modal-box">
          <h3 className="font-semibold text-lg mb-4">Preview Configuration</h3>
          {plan.blocks.map((b, i) => (
            <div key={i} className="alert alert-error text-sm py-2 mb-2">
              <ShieldAlert className="w-4 h-4"/> <span>{b}</span>
            </div>
          ))}
          {plan.warnings && plan.warnings.map((w, i) => (
            <div key={`w${i}`} className="alert alert-warning text-sm py-2 mb-2">
              <span>{w}</span>
            </div>
          ))}
          {plan.targets.map((t, i) => (
            <div key={i} className="mb-3">
              <div className="font-medium mb-1">{t.device}</div>
              <pre className="bg-base-200 rounded-lg p-3 overflow-x-auto text-xs">
                {t.commands.join('\n')}
              </pre>
            </div>
          ))}
          <div className="modal-action">
            <button className="btn btn-ghost btn-sm" onClick={() => setPreviewJob(null)} disabled={applying}>Cancel</button>
            {!plan.blocks.length ? (
              <button className="btn btn-neutral btn-sm" onClick={confirmApplyJob} disabled={applying}>
                {applying ? <span className="loading loading-spinner loading-xs"></span> : <Check className="w-4 h-4"/>}
                Confirm & Apply
              </button>
            ) : hasForceableBlock ? (
              <button className="btn btn-error btn-sm" onClick={handleForceApply} disabled={applying}>
                {applying ? <span className="loading loading-spinner loading-xs"></span> : <ShieldAlert className="w-4 h-4"/>}
                Force Apply
              </button>
            ) : null}
          </div>
        </div>
      </dialog>
    );
  };

  // --- Render Result Modal ---
  const renderResultModal = () => {
    if (!configResult) return null;
    const ok = configResult.state === 'SUCCESS';
    const kind = ok ? 'success' : configResult.state === 'PARTIAL_SUCCESS' ? 'warning' : 'error';
    
    return (
      <dialog className="modal modal-open" style={{ zIndex: 1000 }}>
        <div className="modal-box">
          <div className="flex items-center justify-between mb-4">
            <h3 className="font-semibold text-lg">Result</h3>
            <span className={`badge badge-${kind}`}>{configResult.state.replace('_', ' ')}</span>
          </div>
          {Object.entries(configResult.result.devices).map(([n, d]) => (
            <div key={n} className="mb-3">
              <div className="font-medium mb-1">{n}</div>
              {d.error && <div className="alert alert-error text-sm py-2 mb-2">{d.error}</div>}
              {(d.checks || []).map((c, i) => (
                <div key={i} className={`flex gap-2 items-start py-0.5 text-sm ${c.status === 'FAIL' ? 'text-error' : c.status === 'WARN' ? 'text-warning' : 'text-success'}`}>
                  <span>{c.name} - {c.detail}</span>
                </div>
              ))}
            </div>
          ))}
          <div className="modal-action">
            <button className="btn btn-neutral btn-sm" onClick={() => setConfigResult(null)}>Close</button>
          </div>
        </div>
      </dialog>
    );
  };

  return (
    <section className="view h-full flex flex-col relative">
      <div className="flex items-center justify-between mb-3">
        <h1 className="text-lg font-semibold">Topology</h1>
        <button className="btn btn-neutral btn-sm" onClick={discover} disabled={loading}>
          {loading ? <span className="loading loading-spinner loading-xs"></span> : <Radar className="w-4 h-4" />}
          Discover network
        </button>
      </div>
      
      {/* Full width graph area */}
      <div className="flex-1 w-full min-w-0 bg-base-100 border border-base-300 rounded-box flex flex-col relative">
        <div ref={containerRef} className="flex-1 min-h-0 w-full"></div>
        <div className="absolute bottom-0 left-0 flex flex-wrap gap-x-5 gap-y-1 px-4 py-2 bg-base-100/90 w-full border-t border-base-300 text-xs text-base-content/70 rounded-b-box">
          <span><b className="inline-block w-3 h-3 rounded-sm border-2 border-success align-middle"></b> Online</span>
          <span><b className="inline-block w-3 h-3 rounded-sm border-2 border-error align-middle"></b> Error</span>
          <span><b className="inline-block w-3 h-3 rounded-sm border-2 border-base-content/30 align-middle"></b> Offline / unknown</span>
          <span>Solid link: up</span><span>Red dashed: down</span><span>Dotted: partial discovery (one side reported)</span>
        </div>
      </div>

      {renderHover()}
      {renderDetailModal()}
      {renderPreviewModal()}
      {renderResultModal()}
    </section>
  );
}
