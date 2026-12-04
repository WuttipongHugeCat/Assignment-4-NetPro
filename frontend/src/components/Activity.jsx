import React, { useState, useEffect } from 'react';
import { api } from '../utils/api';

export default function Activity() {
  const [activities, setActivities] = useState([]);
  
  // Format local date to YYYY-MM-DD (en-CA locale does this reliably)
  const getTodayStr = () => new Date().toLocaleDateString('en-CA');
  const [selectedDate, setSelectedDate] = useState(getTodayStr());

  useEffect(() => {
    const loadAudit = async () => {
      try {
        const query = selectedDate ? `?date=${selectedDate}` : '';
        const a = await api(`/audit${query}`);
        setActivities(a);
      } catch (e) {
        console.error(e);
      }
    };
    loadAudit();
  }, [selectedDate]);

  return (
    <section className="view">
      <div className="flex items-center justify-between mb-3">
        <h1 className="text-lg font-semibold">Activity log</h1>
        <div className="flex items-center gap-2">
          <label className="text-sm font-medium text-base-content/70">Date:</label>
          <input 
            type="date" 
            className="input input-bordered input-sm"
            value={selectedDate}
            onChange={(e) => setSelectedDate(e.target.value)}
          />
        </div>
      </div>
      <div className="bg-base-100 border border-base-300 rounded-box overflow-x-auto">
        <table className="table tbl">
          <thead>
            <tr>
              <th>Time</th>
              <th>Action</th>
              <th>Device</th>
              <th>Intent</th>
              <th>Result</th>
              <th>Commands</th>
            </tr>
          </thead>
          <tbody>
            {activities.length ? activities.map((x, i) => {
              const cmds = JSON.parse(x.commands || '[]');
              const res = JSON.parse(x.verification || 'null') || JSON.parse(x.execution || '""');
              const resText = typeof res === 'string' ? res : JSON.stringify(res);
              const kind = ['SUCCESS', 'ok', 'created'].includes(res) ? 'success' : res === 'FAILED' ? 'error' : 'ghost';

              return (
                <tr key={i}>
                  <td className="text-xs whitespace-nowrap">{x.ts.replace('T', ' ')}</td>
                  <td>{x.action}</td>
                  <td>{x.device}</td>
                  <td>{x.intent}</td>
                  <td>
                    <span className={`badge badge-sm badge-${kind}`}>{resText}</span>
                  </td>
                  <td>
                    {cmds.length ? (
                      <details>
                        <summary className="cursor-pointer text-xs">{cmds.length} lines</summary>
                        <pre className="mt-1">{cmds.join('\n')}</pre>
                      </details>
                    ) : '—'}
                  </td>
                </tr>
              );
            }) : (
              <tr>
                <td colSpan="6" className="text-center py-10 text-base-content/60">No activity yet.</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
