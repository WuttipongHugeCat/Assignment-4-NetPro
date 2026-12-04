import React, { useState, useEffect } from 'react';
import { FileSearch, Settings2, ShieldCheck, Target } from 'lucide-react';
import { api } from '../utils/api';
import PreviewModal from './PreviewModal';
import { showToast } from './Toast';

const INTENTS = {
  set_interface_ip: { label: 'Set Interface IP address', scope: 'one', f: [['interface', 'Interface', 'iface'], ['ip', 'IP address', 'text', '10.0.12.1'], ['prefix', 'Prefix length (1-32)', 'number', '30'], ['enable', 'Also enable the interface (no shutdown)', 'check']] },
  interface_no_shutdown: { label: 'Enable interface (no shutdown)', scope: 'one', f: [['interface', 'Interface', 'iface']] },
  interface_shutdown: { label: 'Disable interface (shutdown)', scope: 'one', f: [['interface', 'Interface', 'iface']] },
  interface_description: { label: 'Interface description', scope: 'one', f: [['interface', 'Interface', 'iface'], ['description', 'Description', 'text', 'Link to R2']] },
  add_loopback: { label: 'Add / Update Loopback', scope: 'one', f: [['interface', 'Loopback Number', 'lo_number', '0 - 2147483647'], ['ip', 'IP address', 'text', '1.1.1.1'], ['prefix', 'Prefix length (1-32)', 'number', '32']] },
  remove_loopback: { label: 'Remove Loopback', scope: 'one', f: [['interface', 'Loopback Number', 'lo_number', '0 - 2147483647']] },
  static_route: { label: 'Static / default route', scope: 'one', f: [['network', 'Destination network', 'text', '192.168.3.0'], ['prefix', 'Prefix length (0 = default route)', 'number', '24'], ['next_hop', 'Next-hop IP', 'text', '10.0.12.2']] },
  remove_static_route: { label: 'Remove static / default route', scope: 'one', f: [['network', 'Destination network (0.0.0.0 = default route)', 'text', '192.168.3.0'], ['prefix', 'Prefix length (0 = default route)', 'number', '24'], ['next_hop', 'Next-hop IP (leave blank to remove all routes to this network)', 'text', '']] },
  redistribute: { label: 'Redistribute routes', scope: 'one', f: [['src_proto', 'Source protocol', 'src_proto_select'], ['dst_proto', 'Destination protocol', 'dst_proto_select'], ['src_id', 'Source AS/Process ID (required for EIGRP/OSPF source)', 'number', ''], ['metric', 'Seed metric (optional)', 'text', ''], ['metric_type', 'Metric type (OSPF only, 1 or 2)', 'number', '2']] },
  default_information_originate: { label: 'Advertise default route (default-information originate)', scope: 'one', f: [['protocol', 'Routing protocol', 'dfo_proto_select'], ['process_id', 'Process ID / ASN (leave blank if auto-detected)', 'number', ''], ['always', 'OSPF: originate even without a default route in table', 'check']] },
  rip: { label: 'RIP v2 (no auto-summary)', scope: 'many', f: [] },
  eigrp: { label: 'EIGRP (no auto-summary)', scope: 'many', f: [['asn', 'AS number', 'number', '100']] },
  ospf: { label: 'OSPF', scope: 'many', f: [['process_id', 'Process ID', 'number', '1'], ['area', 'Area', 'number', '0']] },
  no_router: { label: 'Remove routing process (no router)', scope: 'one', f: [['protocol', 'Protocol', 'no_router_proto_select'], ['process_id', 'Process/AS ID (leave blank to auto-detect)', 'number', '']] },
  show_running_config: { label: 'Show running-config', scope: 'one', f: [] }
};

export default function Configure() {
  const [intent, setIntent] = useState('set_interface_ip');
  const [force, setForce] = useState(false);
  const [devices, setDevices] = useState([]);
  const [ifs, setIfs] = useState({});
  
  // Form State
  const [selectedDevice, setSelectedDevice] = useState('');
  const [formData, setFormData] = useState({});
  const [manyData, setManyData] = useState({});
  
  const [previewJob, setPreviewJob] = useState(null);

  useEffect(() => {
    const load = async () => {
      try {
        const devs = await api('/devices');
        setDevices(devs);
        if (devs.length > 0) setSelectedDevice(devs[0].name);
        
        const ifsMap = {};
        for (const d of devs) {
          ifsMap[d.name] = await api(`/devices/${d.id}/interfaces`);
        }
        setIfs(ifsMap);
      } catch (e) {
        console.error(e);
      }
    };
    load();
  }, []);

  const handleFieldChange = (fieldId, value) => {
    setFormData(prev => ({ ...prev, [fieldId]: value }));
  };

  const handleManyChange = (devName, isChecked, textValue) => {
    setManyData(prev => ({
      ...prev,
      [devName]: { checked: isChecked, networks: textValue }
    }));
  };

  const submitCfg = async () => {
    const def = INTENTS[intent];
    const shared = {};
    
    def.f.forEach(([id, , t]) => {
      if (id !== 'interface' || def.scope === 'one') {
        let v = formData[id];
        if (v !== '' && v !== undefined && v !== false) {
          if (t === 'lo_number' && id === 'interface') {
            v = `Loopback${v}`;
          }
          shared[id] = t === 'number' ? Number(v) : v;
        }
      }
    });

    let targets = [];
    if (def.scope === 'one') {
      if (!selectedDevice) return showToast('Select a device', 'warning');
      targets = [{ device: selectedDevice, params: shared }];
    } else {
      targets = Object.entries(manyData)
        .filter(([_, data]) => data.checked)
        .map(([devName, data]) => ({
          device: devName,
          params: {
            ...shared,
            networks: (data.networks || '').split('\n').map(s => s.trim()).filter(Boolean)
          }
        }));
      if (targets.length === 0) return showToast('Select at least one device', 'warning');
    }

    const req = { intent, targets, force };
    try {
      const res = await api('/configuration/preview', req);
      setPreviewJob({ job_id: res.job_id, plan: res.plan });
    } catch (e) {
      showToast(e.message, 'error');
    }
  };

  const def = INTENTS[intent];

  const renderField = ([id, label, type, ph]) => {
    if (type === 'iface') {
      const options = (ifs[selectedDevice] || []).map(i => i.name);
      return (
        <label key={id} className="form-control">
          <span className="label-text mb-1">{label}</span>
          <select 
            className="select select-bordered select-sm"
            value={formData[id] || ''}
            onChange={e => handleFieldChange(id, e.target.value)}
          >
            <option value="">Select interface...</option>
            {options.map(opt => <option key={opt} value={opt}>{opt}</option>)}
          </select>
        </label>
      );
    }
    if (type === 'lo_number') {
      return (
        <label key={id} className="form-control">
          <span className="label-text mb-1">{label}</span>
          <input
            type="number"
            min="0"
            max="2147483647"
            className="input input-bordered input-sm mono"
            placeholder={ph || '0 - 2147483647'}
            value={formData[id] || ''}
            onChange={e => {
              const val = e.target.value;
              if (val === '') {
                handleFieldChange(id, '');
                return;
              }
              const num = parseInt(val, 10);
              if (!isNaN(num) && num >= 0 && num <= 2147483647) {
                handleFieldChange(id, num.toString());
              }
            }}
          />
        </label>
      );
    }
    if (type === 'src_proto_select') {
      return (
        <label key={id} className="form-control">
          <span className="label-text mb-1">{label}</span>
          <select
            className="select select-bordered select-sm"
            value={formData[id] || ''}
            onChange={e => handleFieldChange(id, e.target.value)}
          >
            <option value="">Select source protocol...</option>
            {['connected', 'static', 'rip', 'eigrp', 'ospf'].map(o => <option key={o} value={o}>{o.toUpperCase()}</option>)}
          </select>
        </label>
      );
    }
    if (type === 'dst_proto_select') {
      return (
        <label key={id} className="form-control">
          <span className="label-text mb-1">{label}</span>
          <select
            className="select select-bordered select-sm"
            value={formData[id] || ''}
            onChange={e => handleFieldChange(id, e.target.value)}
          >
            <option value="">Select destination protocol...</option>
            {['rip', 'eigrp', 'ospf'].map(o => <option key={o} value={o}>{o.toUpperCase()}</option>)}
          </select>
        </label>
      );
    }
    if (type === 'dfo_proto_select') {
      return (
        <label key={id} className="form-control">
          <span className="label-text mb-1">{label}</span>
          <select
            className="select select-bordered select-sm"
            value={formData[id] || ''}
            onChange={e => handleFieldChange(id, e.target.value)}
          >
            <option value="">Select protocol...</option>
            {['rip', 'ospf', 'eigrp'].map(o => <option key={o} value={o}>{o.toUpperCase()}</option>)}
          </select>
        </label>
      );
    }
    if (type === 'no_router_proto_select') {
      return (
        <label key={id} className="form-control">
          <span className="label-text mb-1">{label}</span>
          <select
            className="select select-bordered select-sm"
            value={formData[id] || ''}
            onChange={e => handleFieldChange(id, e.target.value)}
          >
            <option value="">Select protocol to remove...</option>
            {['rip', 'eigrp', 'ospf'].map(o => <option key={o} value={o}>{o.toUpperCase()}</option>)}
          </select>
        </label>
      );
    }

    if (type === 'check') {
      return (
        <label key={id} className="label cursor-pointer justify-start gap-2">
          <input 
            type="checkbox" 
            className="checkbox checkbox-sm"
            checked={!!formData[id]}
            onChange={e => handleFieldChange(id, e.target.checked)}
          />
          <span className="label-text">{label}</span>
        </label>
      );
    }
    return (
      <label key={id} className="form-control">
        <span className="label-text mb-1">{label}</span>
        <input 
          type={type === 'number' ? 'number' : 'text'} 
          className={`input input-bordered input-sm ${type === 'text' ? 'mono' : ''}`}
          placeholder={ph || ''}
          value={formData[id] || ''}
          onChange={e => handleFieldChange(id, e.target.value)}
        />
      </label>
    );
  };

  return (
    <section className="view">
      <div className="flex items-center justify-between mb-5">
        <div>
          <h1 className="text-2xl font-bold text-base-content flex items-center gap-2">
            <Settings2 className="w-6 h-6 text-primary" />
            Configuration
          </h1>
          <p className="text-base-content/60 text-sm mt-1">Deploy structured network changes with pre/post verifications.</p>
        </div>
      </div>
      
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left Column: Form Setup */}
        <div className="lg:col-span-8 flex flex-col gap-6">
          <div className="bg-base-100 border border-base-200 shadow-sm rounded-xl overflow-hidden">
            <div className="bg-base-200/50 px-5 py-3 border-b border-base-200 font-medium flex items-center gap-2">
              <span className="badge badge-primary badge-sm">1</span> 
              Intent Selection
            </div>
            <div className="p-5">
              <label className="form-control w-full max-w-md">
                <select 
                  className="select select-bordered focus:border-primary" 
                  value={intent} 
                  onChange={(e) => { setIntent(e.target.value); setFormData({}); }}
                >
                  {Object.entries(INTENTS).map(([k, v]) => (
                    <option key={k} value={k}>{v.label}</option>
                  ))}
                </select>
              </label>
            </div>
          </div>

          <div className="bg-base-100 border border-base-200 shadow-sm rounded-xl overflow-hidden">
            <div className="bg-base-200/50 px-5 py-3 border-b border-base-200 font-medium flex items-center gap-2">
              <span className="badge badge-primary badge-sm">2</span> 
              Parameters & Targets
            </div>
            <div className="p-5 space-y-5">
              {devices.length === 0 ? (
                <div className="alert alert-info text-sm">Add and discover devices in the Devices tab first.</div>
              ) : (
                <>
                  {def.scope === 'one' ? (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div className="md:col-span-2">
                        <label className="form-control max-w-md">
                          <span className="label-text mb-1 font-medium flex items-center gap-1"><Target className="w-4 h-4"/> Target Device</span>
                          <select 
                            className="select select-bordered"
                            value={selectedDevice}
                            onChange={e => { setSelectedDevice(e.target.value); setFormData(prev => ({...prev, interface: ''})); }}
                          >
                            {devices.map(d => <option key={d.name} value={d.name}>{d.name}</option>)}
                          </select>
                        </label>
                      </div>
                      {def.f.map(renderField)}
                    </div>
                  ) : (
                    <div className="space-y-6">
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 bg-base-200/30 p-4 rounded-lg border border-base-200">
                        {def.f.map(renderField)}
                      </div>
                      <div>
                        <h3 className="font-medium mb-3 flex items-center gap-2"><Target className="w-4 h-4"/> Target Devices & Networks</h3>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                          {devices.map(d => {
                            const dState = manyData[d.name] || { checked: false, networks: '' };
                            return (
                              <div key={d.name} className={`border rounded-lg p-3 transition-colors ${dState.checked ? 'border-primary bg-primary/5' : 'border-base-300 bg-base-100'}`}>
                                <label className="label cursor-pointer justify-start gap-3 p-0 mb-2">
                                  <input 
                                    type="checkbox" 
                                    className="checkbox checkbox-sm checkbox-primary"
                                    checked={dState.checked}
                                    onChange={e => handleManyChange(d.name, e.target.checked, dState.networks)}
                                  />
                                  <span className="font-medium text-base-content">{d.name}</span>
                                </label>
                                <div className="pl-7">
                                  <textarea 
                                    disabled={!dState.checked}
                                    className="textarea textarea-bordered textarea-sm w-full mono bg-base-100" 
                                    rows="2" 
                                    placeholder="Networks to advertise&#10;e.g. 10.0.12.0/30"
                                    value={dState.networks}
                                    onChange={e => handleManyChange(d.name, dState.checked, e.target.value)}
                                  ></textarea>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>
          </div>
        </div>

        {/* Right Column: Execution */}
        <div className="lg:col-span-4 sticky top-4">
          <div className="bg-base-100 border border-base-200 shadow-sm rounded-xl overflow-hidden">
            <div className="bg-base-200/50 px-5 py-3 border-b border-base-200 font-medium flex items-center gap-2">
              <span className="badge badge-primary badge-sm">3</span> 
              Execution
            </div>
            <div className="p-5 flex flex-col gap-4">
              <div className="p-3 bg-warning/10 border border-warning/20 rounded-lg text-sm text-base-content/80">
                <ShieldCheck className="w-5 h-5 text-warning mb-2" />
                A dry-run will be performed. You will see a detailed execution plan before any changes are pushed.
              </div>
              


              <button 
                className="btn btn-primary w-full shadow-sm mt-2" 
                onClick={submitCfg}
                disabled={devices.length === 0}
              >
                <FileSearch className="w-4 h-4" />
                Generate Preview
              </button>
            </div>
          </div>
        </div>
      </div>
      
      <PreviewModal 
        previewJob={previewJob} 
        onClose={() => setPreviewJob(null)} 
        onApplySuccess={() => {
          setIntent(null);
          setParams({});
          showToast('Configuration applied successfully', 'success');
        }} 
      />
    </section>
  );
}
