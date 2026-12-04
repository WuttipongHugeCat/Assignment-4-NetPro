import React, { useState } from 'react';
import { Sparkles, ShieldAlert, CircleHelp, FileSearch } from 'lucide-react';
import { api } from '../utils/api';
import PreviewModal from './PreviewModal';
import { showToast } from './Toast';

export default function Assistant() {
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  
  const [previewJob, setPreviewJob] = useState(null);
  const [previewing, setPreviewing] = useState(false);

  const askAI = async () => {
    if (!input.trim()) return;
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const r = await api('/ai/intent', { text: input.trim() });
      setResult(r);
    } catch (e) {
      setError(e.message);
    }
    setLoading(false);
  };

  const previewChanges = async () => {
    if (!result) return;
    setPreviewing(true);
    try {
      const req = { tasks: result.tasks, force: false };
      const res = await api('/configuration/preview', req);
      setPreviewJob({ job_id: res.job_id, plan: res.plan });
    } catch (e) {
      showToast(e.message, 'error');
    }
    setPreviewing(false);
  };

  return (
    <section className="view">
      <h1 className="text-lg font-semibold mb-1">Assistant</h1>
      <p className="text-base-content/60 mb-3">
        Describe the change in Thai or English. The assistant only proposes an intent; nothing is sent to a device until you confirm the preview.
      </p>
      
      <div className="bg-base-100 border border-base-300 rounded-box p-5 max-w-2xl">
        <textarea 
          className="textarea textarea-bordered w-full h-24" 
          placeholder="เช่น ตั้ง OSPF process 1 area 0 ให้ R1 และ R2"
          value={input}
          onChange={e => setInput(e.target.value)}
        ></textarea>
        
        <div className="mt-3">
          <button className="btn btn-neutral btn-sm" onClick={askAI} disabled={loading}>
            {loading ? <span className="loading loading-spinner loading-xs"></span> : <Sparkles className="w-4 h-4" />}
            Analyze request
          </button>
        </div>

        <div className="mt-4 space-y-3">
          {error && (
            <div className="alert alert-warning text-sm py-2">
              {error}. Use Configure for deterministic changes.
            </div>
          )}
          
          {result && (
            <>
              <div className="text-sm">
                Understood {result.tasks?.length || 0} tasks
                {result.confidence != null && <span className="badge badge-ghost badge-sm ml-2">confidence {result.confidence}</span>}
              </div>
              
              {result.tasks?.map((task, tIndex) => (
                <div key={tIndex} className="mb-4">
                  <div className="text-sm font-semibold mb-2">Intent: {task.intent || 'unrecognized'}</div>
                  {task.targets?.map((t, i) => (
                    <div key={i} className="border border-base-300 rounded-lg p-3 mb-2">
                      <div className="font-medium">{t.device}</div>
                      <pre className="mt-1 whitespace-pre-wrap">{JSON.stringify(t.params, null, 1)}</pre>
                    </div>
                  ))}
                </div>
              ))}
              
              {result.problems?.map((p, i) => (
                <div key={`p${i}`} className="alert alert-error text-sm py-2">
                  <ShieldAlert className="w-4 h-4" />
                  <span>{p}</span>
                </div>
              ))}
              
              {result.missing_information?.length > 0 ? (
                <div className="alert alert-info text-sm py-2 items-start">
                  <CircleHelp className="w-4 h-4" />
                  <div>
                    <div className="font-medium">More information needed</div>
                    <ul className="list-disc pl-5">
                      {result.missing_information.map((m, i) => <li key={i}>{m}</li>)}
                    </ul>
                    <div className="mt-1 text-xs">Add the answers to your request and analyze again.</div>
                  </div>
                </div>
              ) : result.problems?.length === 0 ? (
                <button className="btn btn-neutral btn-sm" onClick={previewChanges} disabled={previewing || !result.tasks?.length}>
                  {previewing ? <span className="loading loading-spinner loading-xs"></span> : <FileSearch className="w-4 h-4" />}
                  Preview changes
                </button>
              ) : null}
            </>
          )}
        </div>
      </div>

      <PreviewModal 
        previewJob={previewJob} 
        onClose={() => setPreviewJob(null)} 
        onApplySuccess={() => {
          setInput('');
          setResult(null);
          showToast('Configuration applied successfully', 'success');
        }} 
      />
    </section>
  );
}
