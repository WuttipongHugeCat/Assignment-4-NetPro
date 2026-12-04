import React, { useState, useEffect } from 'react';
import { Routes, Route, useNavigate, useLocation } from 'react-router-dom';
import { Network, Share2, Server, SlidersHorizontal, MessageSquareText, ScrollText, Menu } from 'lucide-react';
import { api } from './utils/api';
import Topology from './components/Topology';
import Devices from './components/Devices';
import Configure from './components/Configure';
import Assistant from './components/Assistant';
import Activity from './components/Activity';
import Toast from './components/Toast';

export default function App() {
  const navigate = useNavigate();
  const location = useLocation();
  const [aiStatus, setAiStatus] = useState({ available: false, model: '' });

  const checkAiStatus = async () => {
    try {
      const s = await api('/ai/status');
      setAiStatus(s);
    } catch {}
  };

  useEffect(() => {
    checkAiStatus();
  }, []);

  const navItems = [
    { path: '/', label: 'Topology', icon: Share2 },
    { path: '/devices', label: 'Devices', icon: Server },
    { path: '/configure', label: 'Configure', icon: SlidersHorizontal },
    { path: '/assistant', label: 'Assistant', icon: MessageSquareText },
    { path: '/activity', label: 'Activity', icon: ScrollText },
  ];

  const sidebarContent = (
    <>
      <div className="flex items-center gap-2 px-2 py-3 font-semibold text-base">
        <Network className="w-5 h-5" />
        Network Automation
      </div>
      
      {navItems.map((item) => (
        <button
          key={item.path}
          className={`btn btn-ghost btn-sm nav-btn ${location.pathname === item.path ? 'active' : ''}`}
          onClick={() => {
            navigate(item.path);
            // close drawer on mobile if open
            const drawer = document.getElementById('my-drawer-2');
            if (drawer) drawer.checked = false;
          }}
        >
          <item.icon className="w-4 h-4" />
          {item.label}
        </button>
      ))}

      <div className="mt-auto px-2 py-2 text-xs text-base-content/60 flex items-center gap-2">
        <span className={`w-2 h-2 rounded-full ${aiStatus.available ? 'bg-success' : 'bg-error'}`}></span>
        <span>{aiStatus.available ? `AI ready \u00b7 ${aiStatus.model}` : 'AI unavailable'}</span>
      </div>
    </>
  );

  return (
    <div className="drawer lg:drawer-open bg-base-200">
      <input id="my-drawer-2" type="checkbox" className="drawer-toggle" />
      
      <div className="drawer-content flex flex-col h-screen overflow-hidden">
        {/* Navbar for mobile */}
        <div className="w-full navbar bg-base-100 border-b border-base-300 lg:hidden">
          <div className="flex-none">
            <label htmlFor="my-drawer-2" className="btn btn-square btn-ghost drawer-button lg:hidden">
              <Menu className="w-5 h-5" />
            </label>
          </div>
          <div className="flex-1 px-2 mx-2 font-semibold flex items-center gap-2">
            <Network className="w-5 h-5" /> Network Automation
          </div>
        </div>

        {/* Main Content */}
        <main className="flex-1 p-3 md:p-5 min-w-0 overflow-y-auto">
          <Routes>
            <Route path="/" element={<Topology />} />
            <Route path="/devices" element={<Devices />} />
            <Route path="/configure" element={<Configure />} />
            <Route path="/assistant" element={<Assistant />} />
            <Route path="/activity" element={<Activity />} />
          </Routes>
        </main>
      </div> 
      
      {/* Sidebar */}
      <div className="drawer-side z-40">
        <label htmlFor="my-drawer-2" aria-label="close sidebar" className="drawer-overlay"></label> 
        <aside className="w-64 md:w-56 h-screen bg-base-100 border-r border-base-300 p-3 flex flex-col gap-1 text-base-content">
          {sidebarContent}
        </aside>
      </div>
      
      <Toast />
    </div>
  );
}
