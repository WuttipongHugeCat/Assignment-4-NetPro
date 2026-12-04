import React, { useState, useEffect } from 'react';
import { Info, CheckCircle2, AlertCircle, AlertTriangle } from 'lucide-react';

export const showToast = (message, type = 'info') => {
  window.dispatchEvent(new CustomEvent('daisy-toast', { detail: { message, type } }));
};

export default function Toast() {
  const [toasts, setToasts] = useState([]);

  useEffect(() => {
    const handleToast = (e) => {
      const id = Date.now() + Math.random();
      const newToast = { id, ...e.detail };
      setToasts(prev => [...prev, newToast]);
      setTimeout(() => {
        setToasts(prev => prev.filter(t => t.id !== id));
      }, 4000);
    };

    window.addEventListener('daisy-toast', handleToast);
    return () => window.removeEventListener('daisy-toast', handleToast);
  }, []);

  if (toasts.length === 0) return null;

  return (
    <div className="toast toast-top toast-center z-[9999]">
      {toasts.map(t => {
        let alertClass = 'alert-info';
        let Icon = Info;
        if (t.type === 'success') { alertClass = 'alert-success'; Icon = CheckCircle2; }
        if (t.type === 'error') { alertClass = 'alert-error'; Icon = AlertCircle; }
        if (t.type === 'warning') { alertClass = 'alert-warning'; Icon = AlertTriangle; }

        return (
          <div key={t.id} className={`alert ${alertClass} shadow-lg py-2 px-4 rounded-box animate-in slide-in-from-top-2`}>
            <Icon className="w-5 h-5 shrink-0" />
            <span className="font-medium text-sm">{t.message}</span>
          </div>
        );
      })}
    </div>
  );
}
