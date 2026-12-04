import React, { useState, useEffect } from 'react';
import { Plus, PlugZap, Trash2, Radar, Edit, RefreshCw, Terminal, Wifi, ShieldCheck } from 'lucide-react';
import { api } from '../utils/api';
import { showToast } from './Toast';

export default function Devices() {
  const [devices, setDevices] = useState([]);
  const [currentPage, setCurrentPage] = useState(1);
  const itemsPerPage = 5;

  const totalPages = Math.ceil(devices.length / itemsPerPage) || 1;

  useEffect(() => {
    if (currentPage > totalPages && totalPages > 0) {
      setCurrentPage(totalPages);
    }
  }, [devices.length, currentPage, totalPages]);

  const currentDevices = devices.slice((currentPage - 1) * itemsPerPage, currentPage * itemsPerPage);

  const loadDevices = async () => {
    try {
      const data = await api('/devices');
      setDevices(data);
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    loadDevices();
  }, []);

  const [isAddModalOpen, setIsAddModalOpen] = useState(false);
  const [connType, setConnType] = useState('SSH');
  const [serialPorts, setSerialPorts] = useState([]);
  const [scanningPorts, setScanningPorts] = useState(false);
  const [formData, setFormData] = useState({ name: '', mgmt_ip: '', username: '', password: '', serial_port: '' });
  const [submitting, setSubmitting] = useState(false);
  const [testingId, setTestingId] = useState(null);
  const [deletingId, setDeletingId] = useState(null); // DaisyUI confirm modal
  const [autoDiscovering, setAutoDiscovering] = useState(false);
  const [editingDevice, setEditingDevice] = useState(null);
  const [editStep, setEditStep] = useState(1);
  const [editConnType, setEditConnType] = useState('SSH');
  const [editAuth, setEditAuth] = useState({ mgmt_ip: '', serial_port: '', username: '', password: '' });
  const [editConfig, setEditConfig] = useState({ new_hostname: '', new_username: '', new_password: '', new_mgmt_interface: '', new_mgmt_ip: '', new_mgmt_prefix: '24' });
  const [deviceInterfaces, setDeviceInterfaces] = useState([]);

  const scanPorts = async () => {
    setScanningPorts(true);
    try {
      const ports = await api('/serial-ports');
      setSerialPorts(ports);
      if (ports.length > 0) {
        setFormData(f => f.serial_port ? f : { ...f, serial_port: ports[0].port });
        setEditAuth(f => f.serial_port ? f : { ...f, serial_port: ports[0].port });
      }
    } catch (e) {
      showToast('Failed to scan serial ports: ' + e.message, 'error');
    }
    setScanningPorts(false);
  };

  const saveDevice = async () => {
    setSubmitting(true);
    try {
      let payload;
      if (connType === 'SSH') {
        payload = { mgmt_ip: formData.mgmt_ip, username: formData.username, password: formData.password, conn_type: 'SSH', confirmed: true };
      } else {
        payload = { serial_port: formData.serial_port, conn_type: 'CONSOLE', confirmed: true };
      }
      await api('/devices', payload);
      setIsAddModalOpen(false);
      setFormData({ name: '', mgmt_ip: '', username: '', password: '', serial_port: '' });
      setConnType('SSH');
      setSerialPorts([]);
      loadDevices();
      showToast('Device added successfully', 'success');
    } catch (e) {
      showToast(e.message, 'error');
    }
    setSubmitting(false);
  };

  const openEditModal = async (device) => {
    setEditingDevice(device);
    setEditStep(1);
    setEditConnType(device.conn_type || 'SSH');
    setEditAuth({ mgmt_ip: device.mgmt_ip || '', serial_port: device.serial_port || '', username: device.username || '', password: '' });
    setEditConfig({ new_hostname: device.name || '', new_username: device.username || '', new_password: '', new_mgmt_interface: '', new_mgmt_ip: '', new_mgmt_prefix: '24' });
    try {
      const ifs = await api(`/devices/${device.id}/interfaces`);
      setDeviceInterfaces(ifs || []);
    } catch (e) {
      setDeviceInterfaces([]);
    }
  };

  const updateDevice = async () => {
    setSubmitting(true);
    try {
      const payload = {
        auth_conn_type: editConnType,
        auth_mgmt_ip: editAuth.mgmt_ip,
        auth_serial_port: editAuth.serial_port,
        auth_username: editAuth.username,
        auth_password: editAuth.password,
        new_hostname: editConfig.new_hostname,
        new_username: editConfig.new_username,
        new_password: editConfig.new_password,
        new_mgmt_interface: editConfig.new_mgmt_interface,
        new_mgmt_ip: editConfig.new_mgmt_ip,
        new_mgmt_prefix: editConfig.new_mgmt_prefix ? parseInt(editConfig.new_mgmt_prefix, 10) : 24
      };
      if (!payload.auth_password) delete payload.auth_password;
      if (!payload.new_password) delete payload.new_password;
      if (!payload.new_username) delete payload.new_username;
      if (!payload.new_mgmt_interface) delete payload.new_mgmt_interface;
      if (!payload.new_mgmt_ip) delete payload.new_mgmt_ip;
      
      await api(`/devices/${editingDevice.id}`, payload, 'PUT');
      setEditingDevice(null);
      loadDevices();
      showToast('Device configured successfully', 'success');
    } catch (e) {
      showToast(e.message, 'error');
    }
    setSubmitting(false);
  };

  const testConn = async (id) => {
    setTestingId(id);
    try {
      const res = await api(`/devices/${id}/test-connection`, {});
      if (!res.ok) {
        showToast(`Connection failed: ${res.message || res.error}`, 'error');
      } else {
        if (res.security_notices && res.security_notices.length > 0) {
          showToast(`Connected! Warning: ${res.security_notices[0]}`, 'warning');
        } else {
          showToast('Connection successful!', 'success');
        }
      }
      loadDevices();
    } catch (e) {
      showToast(e.message, 'error');
    }
    setTestingId(null);
  };

  const confirmDelete = async () => {
    if (!deletingId) return;
    try {
      await api(`/devices/${deletingId}`, null, 'DELETE');
      showToast('Device deleted', 'success');
      loadDevices();
    } catch (e) {
      showToast(e.message, 'error');
    }
    setDeletingId(null);
  };

  const handleAutoDiscover = async () => {
    setAutoDiscovering(true);
    showToast('Auto-discovering CDP neighbors...', 'info');
    try {
      const res = await api('/devices/auto-discover', {});
      if (res.added && res.added.length > 0) {
        showToast(`Discovered and added ${res.added.length} new devices: ${res.added.join(', ')}`, 'success');
        loadDevices();
      } else {
        showToast('No new neighbors found via CDP.', 'info');
      }
    } catch (e) {
      showToast(e.message, 'error');
    }
    setAutoDiscovering(false);
  };

  return (
    <section className="view">
      <div className="flex items-center justify-between mb-3">
        <h1 className="text-lg font-semibold">Devices</h1>
        <div className="flex items-center gap-2">
          <button className="btn btn-outline btn-sm" onClick={handleAutoDiscover} disabled={autoDiscovering}>
            {autoDiscovering ? <span className="loading loading-spinner loading-xs"></span> : <Radar className="w-4 h-4" />}
            Discover CDP
          </button>
          <button className="btn btn-neutral btn-sm" onClick={() => setIsAddModalOpen(true)}>
            <Plus className="w-4 h-4" />
            Add device
          </button>
        </div>
      </div>
      <div className="bg-base-100 border border-base-300 rounded-box overflow-x-auto">
        <table className="table tbl">
          <thead>
            <tr>
              <th>Name</th>
              <th>Management IP</th>
              <th>Platform</th>
              <th>State</th>
              <th>Last discovered</th>
              <th className="text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {devices.length ? currentDevices.map(d => (
              <tr key={d.id}>
                <td className="font-medium">
                  {d.name}
                  {d.hostname && d.hostname !== d.name && <div className="text-xs text-base-content/50">{d.hostname}</div>}
                </td>
                <td className="mono">{d.mgmt_ip}</td>
                <td className="whitespace-nowrap">
                  {d.vendor} {d.platform} &middot;{' '}
                  {d.conn_type === 'SSH' || d.conn_type === 'SSH/CON' ? (
                    <span className="badge badge-info badge-xs gap-1 font-semibold">
                      <ShieldCheck className="w-3 h-3" /> {d.conn_type}
                    </span>
                  ) : (
                    <span className="badge badge-ghost badge-xs gap-1">
                      <Terminal className="w-3 h-3" /> {d.conn_type}
                    </span>
                  )}
                </td>
                <td>
                  <span className={`badge badge-sm badge-${{ONLINE:'success', READY:'success', ERROR:'error', OFFLINE:'ghost', INITIALIZING:'warning', DISCOVERING:'warning'}[d.state] || 'ghost'}`}>{d.state}</span>
                  {d.error && <div className="text-xs text-error mt-1 max-w-xs">{d.error}</div>}
                </td>
                <td className="text-xs text-base-content/60">{d.last_seen || '—'}</td>
                <td className="text-right whitespace-nowrap">
                  <button className="btn btn-outline btn-xs mr-2" onClick={() => testConn(d.id)} disabled={testingId === d.id}>
                    {testingId === d.id ? <span className="loading loading-spinner loading-xs"></span> : <PlugZap className="w-3 h-3" />}
                    Test connection
                  </button>
                  <button className="btn btn-ghost btn-xs mr-1 text-base-content/70" onClick={() => openEditModal(d)} disabled={testingId === d.id || deletingId === d.id}>
                    <Edit className="w-3 h-3" />
                  </button>
                  <button className="btn btn-ghost btn-xs text-error" onClick={() => setDeletingId(d.id)} disabled={testingId === d.id || deletingId === d.id}>
                    <Trash2 className="w-3 h-3" />
                  </button>
                </td>
              </tr>
            )) : (
              <tr>
                <td colSpan="6" className="text-center py-10 text-base-content/60">No devices yet. Add at least three Cisco IOS devices to build a topology.</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {totalPages > 1 && (
        <div className="flex justify-center mt-4">
          <div className="join">
            <button 
              className="join-item btn btn-sm" 
              onClick={() => setCurrentPage(p => Math.max(1, p - 1))}
              disabled={currentPage === 1}
            >
              «
            </button>
            <button className="join-item btn btn-sm pointer-events-none">
              Page {currentPage} of {totalPages}
            </button>
            <button 
              className="join-item btn btn-sm" 
              onClick={() => setCurrentPage(p => Math.min(totalPages, p + 1))}
              disabled={currentPage === totalPages}
            >
              »
            </button>
          </div>
        </div>
      )}

      {editingDevice && (
        <dialog className="modal modal-open">
          <div className="modal-box">
            <h3 className="font-semibold text-lg mb-4">Edit device</h3>
            
            {editStep === 1 ? (
              <>
                <p className="mb-4 text-sm text-base-content/70">Step 1: Select connection method for configuration.</p>
                <div className="flex gap-2 mb-4 p-1 bg-base-200 rounded-lg">
                  <button className={`flex-1 btn btn-sm gap-2 ${editConnType === 'SSH' ? 'btn-neutral shadow' : 'btn-ghost'}`} onClick={() => setEditConnType('SSH')}><Wifi className="w-4 h-4" /> SSH</button>
                  <button className={`flex-1 btn btn-sm gap-2 ${editConnType === 'CONSOLE' ? 'btn-neutral shadow' : 'btn-ghost'}`} onClick={() => { setEditConnType('CONSOLE'); scanPorts(); }}><Terminal className="w-4 h-4" /> Console</button>
                </div>


                {editConnType === 'SSH' ? (
                  <div className="grid grid-cols-2 gap-3 mb-4">
                    <label className="form-control col-span-2">
                      <span className="label-text mb-1">Management IP</span>
                      <input className="input input-bordered input-sm mono" value={editAuth.mgmt_ip} onChange={e => setEditAuth({...editAuth, mgmt_ip: e.target.value})} />
                    </label>
                    <label className="form-control">
                      <span className="label-text mb-1">Username</span>
                      <input className="input input-bordered input-sm" value={editAuth.username} onChange={e => setEditAuth({...editAuth, username: e.target.value})} />
                    </label>
                    <label className="form-control">
                      <span className="label-text mb-1">Password</span>
                      <input type="text" style={{ WebkitTextSecurity: 'disc' }} autoComplete="off" placeholder="Registered password" className="input input-bordered input-sm" value={editAuth.password} onChange={e => setEditAuth({...editAuth, password: e.target.value})} />
                    </label>
                  </div>
                ) : (
                  <div className="mb-4">
                    <div className="flex items-center justify-between mb-2">
                      <span className="label-text">Serial port</span>
                      <button className="btn btn-ghost btn-xs gap-1" onClick={scanPorts} disabled={scanningPorts}>
                        {scanningPorts ? <span className="loading loading-spinner loading-xs"></span> : <RefreshCw className="w-3 h-3" />}
                        Rescan
                      </button>
                    </div>
                    {serialPorts.length > 0 ? (
                      <select className="select select-bordered select-sm w-full mono" value={editAuth.serial_port} onChange={e => setEditAuth({...editAuth, serial_port: e.target.value})}>
                        {serialPorts.map(p => <option key={p.port} value={p.port}>{p.port} — {p.description}</option>)}
                      </select>
                    ) : (
                      <div className="flex flex-col items-center gap-2 py-4 text-sm text-base-content/60 bg-base-200 rounded-lg">
                        {scanningPorts ? <><span className="loading loading-spinner loading-sm"></span><span>Scanning...</span></> : <><Terminal className="w-8 h-8 opacity-30" /><span>No serial ports found</span><button className="btn btn-xs btn-ghost" onClick={scanPorts}>Scan again</button></>}
                      </div>
                    )}
                  </div>
                )}
                <div className="modal-action">
                  <button className="btn btn-ghost btn-sm" onClick={() => setEditingDevice(null)}>Cancel</button>
                  <button className="btn btn-primary btn-sm" onClick={() => setEditStep(2)} disabled={editConnType === 'CONSOLE' && !editAuth.serial_port}>Next step</button>
                </div>
              </>
            ) : (
              <>
                <p className="mb-4 text-sm text-base-content/70">Step 2: Configure new hostname and credentials.</p>
                <div className="grid grid-cols-2 gap-3 mb-4">
                  <label className="form-control col-span-2">
                    <span className="label-text mb-1">New Hostname</span>
                    <input className="input input-bordered input-sm" value={editConfig.new_hostname} onChange={e => setEditConfig({...editConfig, new_hostname: e.target.value})} />
                  </label>
                  <label className="form-control">
                    <span className="label-text mb-1">New Username (optional)</span>
                    <input className="input input-bordered input-sm" value={editConfig.new_username} onChange={e => setEditConfig({...editConfig, new_username: e.target.value})} />
                  </label>
                  <label className="form-control">
                    <span className="label-text mb-1">New Password</span>
                    <input type="text" style={{ WebkitTextSecurity: 'disc' }} autoComplete="off" placeholder="Leave blank to keep" className="input input-bordered input-sm" value={editConfig.new_password} onChange={e => setEditConfig({...editConfig, new_password: e.target.value})} />
                  </label>
                </div>

                <p className="mb-2 mt-4 text-sm font-semibold">Management IP Configuration</p>
                <div className="grid grid-cols-2 gap-3 mb-4">
                  <label className="form-control col-span-2">
                    <span className="label-text mb-1">Management Interface (ขาที่ค้นเจอ)</span>
                    <input list={`interfaces-${editingDevice.id}`} className="input input-bordered input-sm" placeholder="e.g. GigabitEthernet0/0" value={editConfig.new_mgmt_interface} onChange={e => setEditConfig({...editConfig, new_mgmt_interface: e.target.value})} />
                    <datalist id={`interfaces-${editingDevice.id}`}>
                      {deviceInterfaces.map(i => (
                        <option key={i.name} value={i.name}>{i.name} {i.ip ? `(${i.ip})` : ''}</option>
                      ))}
                    </datalist>
                  </label>
                  <label className="form-control">
                    <span className="label-text mb-1">New IP Address</span>
                    <input className="input input-bordered input-sm mono" placeholder="e.g. 192.168.1.10" value={editConfig.new_mgmt_ip} onChange={e => setEditConfig({...editConfig, new_mgmt_ip: e.target.value})} />
                  </label>
                  <label className="form-control">
                    <span className="label-text mb-1">Subnet Prefix</span>
                    <input type="number" min="1" max="32" className="input input-bordered input-sm" placeholder="24" value={editConfig.new_mgmt_prefix} onChange={e => setEditConfig({...editConfig, new_mgmt_prefix: e.target.value})} />
                  </label>
                </div>
                <div className="modal-action">
                  <button className="btn btn-ghost btn-sm" onClick={() => setEditStep(1)}>Back</button>
                  <button className="btn btn-neutral btn-sm" onClick={updateDevice} disabled={submitting}>
                    {submitting ? <span className="loading loading-spinner loading-xs"></span> : <Edit className="w-4 h-4" />}
                    Apply changes
                  </button>
                </div>
              </>
            )}
          </div>
          <div className="modal-backdrop" onClick={() => !submitting && setEditingDevice(null)}></div>
        </dialog>
      )}

      {isAddModalOpen && (
        <dialog className="modal modal-open">
          <div className="modal-box">
            <h3 className="font-semibold text-lg mb-4">Add device</h3>

            {/* Connection type selector */}
            <div className="flex gap-2 mb-4 p-1 bg-base-200 rounded-lg">
              <button
                className={`flex-1 btn btn-sm gap-2 ${connType === 'SSH' ? 'btn-neutral shadow' : 'btn-ghost'}`}
                onClick={() => setConnType('SSH')}
              >
                <Wifi className="w-4 h-4" /> SSH
              </button>
              <button
                className={`flex-1 btn btn-sm gap-2 ${connType === 'CONSOLE' ? 'btn-neutral shadow' : 'btn-ghost'}`}
                onClick={() => { setConnType('CONSOLE'); scanPorts(); }}
              >
                <Terminal className="w-4 h-4" /> Console (Serial)
              </button>
            </div>



            <div className="grid grid-cols-2 gap-3">

              {connType === 'SSH' ? (
                <>
                  <label className="form-control col-span-2">
                    <span className="label-text mb-1">Management IP</span>
                    <input className="input input-bordered input-sm mono" placeholder="192.168.100.101" value={formData.mgmt_ip} onChange={e => setFormData({...formData, mgmt_ip: e.target.value})} />
                  </label>
                  <label className="form-control">
                    <span className="label-text mb-1">Username</span>
                    <input className="input input-bordered input-sm" autoComplete="off" placeholder="admin" value={formData.username} onChange={e => setFormData({...formData, username: e.target.value})} />
                  </label>
                  <label className="form-control">
                    <span className="label-text mb-1">Password</span>
                    <input type="text" style={{ WebkitTextSecurity: 'disc' }} className="input input-bordered input-sm" autoComplete="off" value={formData.password} onChange={e => setFormData({...formData, password: e.target.value})} />
                  </label>
                </>
              ) : (
                <div className="col-span-2">
                  <div className="flex items-center justify-between mb-2">
                    <span className="label-text">Serial port</span>
                    <button className="btn btn-ghost btn-xs gap-1" onClick={scanPorts} disabled={scanningPorts}>
                      {scanningPorts ? <span className="loading loading-spinner loading-xs"></span> : <RefreshCw className="w-3 h-3" />}
                      Rescan
                    </button>
                  </div>
                  {serialPorts.length > 0 ? (
                    <select
                      className="select select-bordered select-sm w-full mono"
                      value={formData.serial_port}
                      onChange={e => setFormData({...formData, serial_port: e.target.value})}
                    >
                      {serialPorts.map(p => (
                        <option key={p.port} value={p.port}>{p.port} — {p.description}</option>
                      ))}
                    </select>
                  ) : (
                    <div className="flex flex-col items-center gap-2 py-4 text-sm text-base-content/60 bg-base-200 rounded-lg">
                      {scanningPorts ? (
                        <><span className="loading loading-spinner loading-sm"></span><span>Scanning...</span></>
                      ) : (
                        <><Terminal className="w-8 h-8 opacity-30" /><span>No serial ports found</span><button className="btn btn-xs btn-ghost" onClick={scanPorts}>Scan again</button></>
                      )}
                    </div>
                  )}
                  <p className="text-xs text-base-content/50 mt-2">Baud: 9600 · 8N1 · No flow control</p>
                </div>
              )}
            </div>

            {connType === 'SSH' && (
              <p className="text-xs text-base-content/60 mt-3">The password stays on this server and is never sent to the AI or returned by the API.</p>
            )}
            {connType === 'CONSOLE' && (
              <p className="text-xs text-base-content/60 mt-3">Console access connects directly via the serial cable. No IP or credentials needed at this stage.</p>
            )}

            <div className="modal-action">
              <button className="btn btn-ghost btn-sm" onClick={() => { setIsAddModalOpen(false); setConnType('SSH'); setSerialPorts([]); }}>Cancel</button>
              <button className="btn btn-neutral btn-sm" onClick={saveDevice} disabled={submitting || (connType === 'CONSOLE' && !formData.serial_port)}>
                {submitting ? <span className="loading loading-spinner loading-xs"></span> : <Plus className="w-4 h-4" />}
                Add device
              </button>
            </div>
          </div>
          <div className="modal-backdrop" onClick={() => !submitting && setIsAddModalOpen(false)}></div>
        </dialog>
      )}

      {deletingId && (
        <dialog className="modal modal-open z-50">
          <div className="modal-box">
            <h3 className="font-bold text-lg">Confirm Delete</h3>
            <p className="py-4">Are you sure you want to delete this device? This action cannot be undone.</p>
            <div className="modal-action">
              <button className="btn btn-ghost btn-sm" onClick={() => setDeletingId(null)}>Cancel</button>
              <button className="btn btn-error btn-sm" onClick={confirmDelete}>Delete</button>
            </div>
          </div>
          <div className="modal-backdrop" onClick={() => setDeletingId(null)}></div>
        </dialog>
      )}
    </section>
  );
}
