import { useState, useEffect } from 'react';
import { 
  ShieldAlert, Shield, ShieldCheck, Radio, Server, Activity, 
  Settings, HelpCircle, Code, FileText, LayoutDashboard, Eye, UserCheck
} from 'lucide-react';
import { 
  Packet, Alert, DetectionRule, IOCThreat, 
  FirewallRule, SIEMConfig, IncidentReport, UserRole 
} from './types';

// Tab sub-components imports
import NetworkDashboard from './components/NetworkDashboard';
import PacketSnifferTab from './components/PacketSnifferTab';
import RulesEditorTab from './components/RulesEditorTab';
import ThreatIntelTab from './components/ThreatIntelTab';
import FirewallAndSiemTab from './components/FirewallAndSiemTab';
import ReportsTab from './components/ReportsTab';
import AiAnalystDrawer from './components/AiAnalystDrawer';

export default function App() {
  const [activeTab, setActiveTab] = useState<'dashboard' | 'sniffer' | 'rules' | 'threat-intel' | 'firewall-siem' | 'reports'>('dashboard');
  const [userRole, setUserRole] = useState<UserRole>('Admin'); // Role selector simulation for RBAC demo
  
  // Back-end data synced state
  const [nidsStatus, setNidsStatus] = useState<any>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [packets, setPackets] = useState<Packet[]>([]);
  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [threats, setThreats] = useState<IOCThreat[]>([]);
  const [firewallRules, setFirewallRules] = useState<FirewallRule[]>([]);
  const [isCapturing, setIsCapturing] = useState(true);

  // Selector state for Ai analytics detail drawer
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);

  // -------------------------------------------------------------
  // DATA FETCHING & POLLING INTERVALS
  // -------------------------------------------------------------
  const fetchStatusAndMetrics = async () => {
    try {
      const res = await fetch('/api/status');
      if (res.ok) {
        const data = await res.json();
        setNidsStatus(data);
        setIsCapturing(data.captureActive);
      }
    } catch (err) {
      console.error('Error fetching NIDS status metrics:', err);
    }
  };

  const fetchAlertsLog = async () => {
    try {
      const res = await fetch('/api/alerts');
      if (res.ok) {
        const data = await res.json();
        setAlerts(data);
      }
    } catch (err) {
      console.error('Error fetching security alerts log:', err);
    }
  };

  const fetchPacketsStream = async () => {
    try {
      const res = await fetch('/api/packets');
      if (res.ok) {
        const data = await res.json();
        setPackets(data);
      }
    } catch (err) {
      console.error('Error fetching sniffer packets:', err);
    }
  };

  const fetchRulesDatabase = async () => {
    try {
      const res = await fetch('/api/rules');
      if (res.ok) {
        const data = await res.json();
        setRules(data);
      }
    } catch (err) {
      console.error('Error fetching custom rules database:', err);
    }
  };

  const fetchThreatIntelligence = async () => {
    try {
      const res = await fetch('/api/threat-intel');
      if (res.ok) {
        const data = await res.json();
        setThreats(data);
      }
    } catch (err) {
      console.error('Error fetching Threat Intelligence:', err);
    }
  };

  const fetchFirewallRules = async () => {
    try {
      const res = await fetch('/api/firewall');
      if (res.ok) {
        const data = await res.json();
        setFirewallRules(data);
      }
    } catch (err) {
      console.error('Error fetching firewall blocks table:', err);
    }
  };

  // Boot configuration trigger
  useEffect(() => {
    fetchStatusAndMetrics();
    fetchAlertsLog();
    fetchRulesDatabase();
    fetchThreatIntelligence();
    fetchFirewallRules();

    // Setup active poll loops
    const metricsTimer = setInterval(fetchStatusAndMetrics, 3000);
    const alertsTimer = setInterval(fetchAlertsLog, 3000);
    const packetsTimer = setInterval(fetchPacketsStream, 1500); // Poll quick packet streams

    return () => {
      clearInterval(metricsTimer);
      clearInterval(alertsTimer);
      clearInterval(packetsTimer);
    };
  }, []);

  // -------------------------------------------------------------
  // DYNAMIC OPERATIONS TRIGGERS
  // -------------------------------------------------------------
  const handleControlCapture = async (action: string) => {
    try {
      const res = await fetch('/api/control', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action }),
      });
      if (res.ok) {
        const data = await res.json();
        setIsCapturing(data.captureActive);
        fetchStatusAndMetrics();
        fetchAlertsLog();
        fetchPacketsStream();
      }
    } catch (err) {
      console.error('Error modifying capture engine control:', err);
    }
  };

  const handleTriggerSimulate = async (type: string) => {
    try {
      await fetch('/api/simulate-attack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type }),
      });
      // Force prompt refresh
      setTimeout(() => {
        fetchAlertsLog();
        fetchPacketsStream();
      }, 500);
    } catch (err) {
      console.error('Error launching signature exploit simulation:', err);
    }
  };

  const handleCreateRule = async (ruleParams: Partial<DetectionRule>) => {
    try {
      const res = await fetch('/api/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(ruleParams),
      });
      if (res.ok) {
        fetchRulesDatabase();
      }
    } catch (err) {
      console.error('Error saving signature rule:', err);
    }
  };

  const handleToggleRule = async (id: string) => {
    try {
      const res = await fetch(`/api/rules/${id}/toggle`, { method: 'POST' });
      if (res.ok) {
        fetchRulesDatabase();
      }
    } catch (err) {
      console.error('Error toggling rule execution states:', err);
    }
  };

  const handleDeleteRule = async (id: string) => {
    try {
      const res = await fetch(`/api/rules/${id}`, { method: 'DELETE' });
      if (res.ok) {
        fetchRulesDatabase();
      }
    } catch (err) {
      console.error('Error deleting signature from database:', err);
    }
  };

  const handleCreateThreat = async (threatParams: Partial<IOCThreat>) => {
    try {
      const res = await fetch('/api/threat-intel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(threatParams),
      });
      if (res.ok) {
        fetchThreatIntelligence();
      }
    } catch (err) {
      console.error('Error adding threat intelligence indicator:', err);
    }
  };

  const handleDeleteThreat = async (id: string) => {
    try {
      const res = await fetch(`/api/threat-intel/${id}`, { method: 'DELETE' });
      if (res.ok) {
        fetchThreatIntelligence();
      }
    } catch (err) {
      console.error('Error deleting Threat Indicator:', err);
    }
  };

  const handleCreateFirewall = async (fwParams: Partial<FirewallRule>) => {
    try {
      const res = await fetch('/api/firewall', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(fwParams),
      });
      if (res.ok) {
        fetchFirewallRules();
      }
    } catch (err) {
      console.error('Error writing firewall filter hold:', err);
    }
  };

  const handleDeleteFirewall = async (id: string) => {
    try {
      const res = await fetch(`/api/firewall/${id}`, { method: 'DELETE' });
      if (res.ok) {
        fetchFirewallRules();
      }
    } catch (err) {
      console.error('Error releasing firewall quarantine lock:', err);
    }
  };

  const handleUpdateSiem = async (siemParams: SIEMConfig) => {
    try {
      const res = await fetch('/api/siem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(siemParams),
      });
      if (res.ok) {
        fetchStatusAndMetrics();
      }
    } catch (err) {
      console.error('Error updating SIEM telemetry destinations:', err);
    }
  };

  const handleGenerateReport = async (title: string, range: string, author: string): Promise<IncidentReport> => {
    const res = await fetch('/api/generate-report', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title, range, generatedBy: author })
    });
    if (res.ok) {
      return await res.json();
    }
    throw new Error('Failed to parse response JSON for report.');
  };

  const handleUpdateAlertStatus = async (id: string, status: 'mitigated' | 'false_positive' | 'investigating') => {
    try {
      const res = await fetch(`/api/alerts/${id}/status`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status })
      });
      if (res.ok) {
        fetchAlertsLog();
        // Update selected drawer detail to avoid stale status badge
        setSelectedAlert((prev) => prev && prev.id === id ? { ...prev, status } : prev);
      }
    } catch (err) {
      console.error('Error updating log triage alert status:', err);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans selection:bg-indigo-500/30 selection:text-white">
      {/* Dynamic Security Operations Header Bar */}
      <header className="border-b border-slate-900 bg-slate-950/80 backdrop-blur sticky top-0 z-40 select-none">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-gradient-to-tr from-rose-500 to-indigo-600 flex items-center justify-center border border-rose-500/25 shadow-lg shadow-rose-500/10">
              <ShieldAlert className="w-5 h-5 text-white" />
            </div>
            <div>
              <h1 className="font-display text-sm font-semibold tracking-wider text-slate-100 uppercase flex items-center gap-2">
                NexusGuard <span className="text-[11px] text-indigo-400 font-mono lowercase bg-indigo-500/10 px-1.5 py-0.5 rounded border border-indigo-500/20 tracking-normal normal-case">NIDRS v4.5</span>
              </h1>
              <span className="text-[10px] text-slate-500 font-mono tracking-normal block">
                AI-Powered Network Intrusion Detection and Response System
              </span>
            </div>
          </div>

          {/* Controls right: RBAC selector with details + Network telemetry indicator */}
          <div className="flex items-center gap-4">
            <div className="hidden sm:flex items-center gap-2 bg-slate-900/90 px-3 py-1.5 rounded-full border border-slate-800 text-xs text-slate-400 font-mono">
              <Activity className="w-3.5 h-3.5 text-teal-400 animate-pulse" />
              <span>SENSOR S1: CONNECTED</span>
            </div>

            {/* Interactive Selector representing simulated RBAC permissions */}
            <div className="flex items-center gap-1.5 bg-slate-900 px-3 py-1.5 rounded-xl border border-slate-850">
              <UserCheck className="w-3.5 h-3.5 text-indigo-400" />
              <select
                id="rbac-role-select"
                value={userRole}
                onChange={(e) => setUserRole(e.target.value as UserRole)}
                className="bg-transparent text-xs text-slate-200 focus:outline-none font-sans font-medium cursor-pointer pr-1"
                title="Simulate Role Based Access Control permissions"
              >
                <option value="Admin" className="bg-slate-950 text-slate-200">Admin (Write/Block)</option>
                <option value="Security Analyst" className="bg-slate-950 text-slate-200">Analyst (Triage)</option>
                <option value="Viewer" className="bg-slate-950 text-slate-200">Viewer (Read-Only)</option>
              </select>
            </div>
          </div>
        </div>
      </header>

      {/* Main Container Layout */}
      <div className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-6 flex flex-col md:flex-row gap-6">
        
        {/* Navigation Rail layout on Left */}
        <aside className="md:w-56 shrink-0 space-y-1.5 select-none md:sticky md:top-20 md:self-start">
          <span className="text-[9px] font-bold text-slate-600 block uppercase font-mono tracking-wider pl-3 mb-2">SOC MONITORING</span>
          
          <button
            id="tab-dashboard"
            onClick={() => setActiveTab('dashboard')}
            className={`w-full py-2.5 px-3 rounded-xl text-xs font-semibold flex items-center gap-3 transition cursor-pointer text-left ${
              activeTab === 'dashboard' ? 'bg-indigo-650/15 bg-indigo-600/10 text-indigo-400 border border-indigo-900/40' : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            <LayoutDashboard className="w-4 h-4 shrink-0" />
            <span>Overview Dashboard</span>
          </button>

          <button
            id="tab-sniffer"
            onClick={() => setActiveTab('sniffer')}
            className={`w-full py-2.5 px-3 rounded-xl text-xs font-semibold flex items-center gap-3 transition cursor-pointer text-left ${
              activeTab === 'sniffer' ? 'bg-indigo-650/15 bg-indigo-600/10 text-indigo-400 border border-indigo-900/40' : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            <Eye className="w-4 h-4 shrink-0" />
            <span>Packet Sniffer</span>
          </button>

          <span className="text-[9px] font-bold text-slate-600 block uppercase font-mono tracking-wider pl-3 pt-4 mb-2">DEFENSIVE STACK</span>

          <button
            id="tab-rules"
            onClick={() => setActiveTab('rules')}
            className={`w-full py-2.5 px-3 rounded-xl text-xs font-semibold flex items-center gap-3 transition cursor-pointer text-left ${
              activeTab === 'rules' ? 'bg-indigo-650/15 bg-indigo-600/10 text-indigo-400 border border-indigo-900/40' : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            <Code className="w-4 h-4 shrink-0" />
            <span>Detection Signatures</span>
          </button>

          <button
            id="tab-threat-intel"
            onClick={() => setActiveTab('threat-intel')}
            className={`w-full py-2.5 px-3 rounded-xl text-xs font-semibold flex items-center gap-3 transition cursor-pointer text-left ${
              activeTab === 'threat-intel' ? 'bg-indigo-650/15 bg-indigo-600/10 text-indigo-400 border border-indigo-900/40' : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            <ShieldCheck className="w-4 h-4 shrink-0" />
            <span>Threat Intelligence</span>
          </button>

          <button
            id="tab-firewall-siem"
            onClick={() => setActiveTab('firewall-siem')}
            className={`w-full py-2.5 px-3 rounded-xl text-xs font-semibold flex items-center gap-3 transition cursor-pointer text-left ${
              activeTab === 'firewall-siem' ? 'bg-indigo-650/15 bg-indigo-600/10 text-indigo-400 border border-indigo-900/40' : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            <Server className="w-4 h-4 shrink-0" />
            <span>Firewall & SIEM</span>
          </button>

          <button
            id="tab-reports"
            onClick={() => setActiveTab('reports')}
            className={`w-full py-2.5 px-3 rounded-xl text-xs font-semibold flex items-center gap-3 transition cursor-pointer text-left ${
              activeTab === 'reports' ? 'bg-indigo-650/15 bg-indigo-600/10 text-indigo-400 border border-indigo-900/40' : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            <FileText className="w-4 h-4 shrink-0" />
            <span>Compliance Reports</span>
          </button>
        </aside>

        {/* Content main Tab switcher */}
        <main className="flex-1 min-w-0">
          {activeTab === 'dashboard' && (
            <NetworkDashboard
              nidsStatus={nidsStatus}
              alerts={alerts}
              recentPackets={packets}
              onTriggerSimulate={handleTriggerSimulate}
              onSelectAlert={setSelectedAlert}
              onControlCapture={handleControlCapture}
              isCapturing={isCapturing}
            />
          )}

          {activeTab === 'sniffer' && (
            <PacketSnifferTab
              packets={packets}
              onTriggerSimulate={handleTriggerSimulate}
              isCapturing={isCapturing}
              onControlCapture={handleControlCapture}
            />
          )}

          {activeTab === 'rules' && (
            <RulesEditorTab
              rules={rules}
              onCreateRule={handleCreateRule}
              onToggleRule={handleToggleRule}
              onDeleteRule={handleDeleteRule}
              userRole={userRole}
            />
          )}

          {activeTab === 'threat-intel' && (
            <ThreatIntelTab
              threats={threats}
              onAddThreat={handleCreateThreat}
              onDeleteThreat={handleDeleteThreat}
              userRole={userRole}
            />
          )}

          {activeTab === 'firewall-siem' && (
            <FirewallAndSiemTab
              firewallRules={firewallRules}
              siemConfig={nidsStatus?.siemConfig || { enabled: true, host: '127.0.0.1', port: 514, format: 'json', system: 'Generic' }}
              onAddFirewall={handleCreateFirewall}
              onDeleteFirewall={handleDeleteFirewall}
              onUpdateSiem={handleUpdateSiem}
              userRole={userRole}
            />
          )}

          {activeTab === 'reports' && (
            <ReportsTab
              alerts={alerts}
              firewallRules={firewallRules}
              onGenerateReport={handleGenerateReport}
              userRole={userRole}
            />
          )}
        </main>
      </div>

      {/* Ai analysts side triage drawer overlay */}
      <AiAnalystDrawer
        alert={selectedAlert}
        onClose={() => setSelectedAlert(null)}
        onBlockIp={(ip, reason) => handleCreateFirewall({ blockedIp: ip, reason, type: 'permanent' })}
        onUpdateStatus={handleUpdateAlertStatus}
        firewallRules={firewallRules}
        userRole={userRole}
      />
    </div>
  );
}
