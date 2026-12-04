import React, { useState } from 'react';
import { ShieldAlert, Check } from 'lucide-react';
import { api } from '../utils/api';
import { showToast } from './Toast';

export default function PreviewModal({ previewJob, onClose, onApplySuccess }) {
  const [applying, setApplying] = useState(false);
  const [configResult, setConfigResult] = useState(null);

  if (!previewJob) return null;
  const { plan } = previewJob;

  const confirmApplyJob = async () => {
    setApplying(true);
    try {
      const res = await api('/configuration/apply', { job_id: previewJob.job_id, confirmed: true, typed: 'CONFIRM' });
      setConfigResult(res);
      if (onApplySuccess) onApplySuccess();
    } catch (e) {
      showToast(e.message, 'error');
    }
    setApplying(false);
  };

  const handleClose = () => {
    setConfigResult(null);
    if (onClose) onClose();
  };

  if (configResult) {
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
              {d.cli_output && (
                <div className="mt-2 border border-base-300 rounded-lg overflow-hidden">
                  <div className="bg-base-200 px-3 py-1 text-xs font-semibold border-b border-base-300 flex items-center justify-between">
                    Raw Output
                  </div>
                  <pre className="p-3 text-xs max-h-64 overflow-y-auto whitespace-pre-wrap bg-base-100">{d.cli_output}</pre>
                </div>
              )}
            </div>
          ))}
          <div className="modal-action">
            <button className="btn btn-neutral btn-sm" onClick={handleClose}>Close</button>
          </div>
        </div>
      </dialog>
    );
  }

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
        {plan.impact && plan.impact.length > 0 && (
          <div className="mb-3">
            <div className="font-medium mb-1">Potential impact</div>
            <ul className="list-disc pl-5 text-base-content/80 text-sm">
              {plan.impact.map((imp, i) => <li key={i}>{imp}</li>)}
            </ul>
          </div>
        )}
        <div className="modal-action">
          <button className="btn btn-ghost btn-sm" onClick={handleClose} disabled={applying}>Cancel</button>
          {!plan.blocks.length && (
            <button className="btn btn-neutral btn-sm" onClick={confirmApplyJob} disabled={applying}>
              {applying ? <span className="loading loading-spinner loading-xs"></span> : <Check className="w-4 h-4"/>}
              Confirm & Apply
            </button>
          )}
        </div>
      </div>
    </dialog>
  );
}
