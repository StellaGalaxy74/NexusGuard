import { useState } from 'react';
import { 
  ResponsiveContainer, LineChart, Line, XAxis, YAxis, 
  CartesianGrid, Tooltip as ChartTooltip, BarChart, Bar, Cell, 
  PieChart, Pie, AreaChart, Area
} from 'recharts';
import { 
  ShieldAlert, Radio, Server, Activity, ArrowRight,
  TrendingUp, RefreshCw, AlertTriangle, Play, Square, RefreshCcw
} from 'lucide-react';
import { Alert, Packet } from '../types';
import RadarThreatMap from './RadarThreatMap';

interface DashboardProps {
  nidsStatus: any;
  alerts: Alert[];
  recentPackets: Packet[];
  onTriggerSimulate: (type: string) => void;
  onSelectAlert: (alert: Alert) => void;
  onControlCapture: (action: string) => void;
  isCapturing: boolean;
}

export default function NetworkDashboard({
  nidsStatus,
  alerts,
  recentPackets,
  onTriggerSimulate,
  onSelectAlert,
  onControlCapture,
  isCapturing
}: DashboardProps) {
  const [activeMetricTab, setActiveMetricTab] = useState<'throughput' | 'severity' | 'protocols'>('throughput');

  const stats = nidsStatus?.statistics || { totalPackets: 0, totalBytes: 0, systemUptimeSeconds: 0 };
  const severityBreakdown = nidsStatus?.severityBreakdown || { Critical: 0, High: 0, Medium: 0, Low: 0 };
  const blockedCount = nidsStatus?.blockedCount || 0;

  // Render protocol data
  const protocolCountMap: Record<string, number> = {};
  recentPackets.forEach(p => {
    protocolCountMap[p.protocol] = (protocolCountMap[p.protocol] || 0) + 1;
  });
  const pieData = Object.entries(protocolCountMap).map(([name, value]) => ({ name, value }));

  // Color map for chart items
  const SEVERITY_COLORS = {
    Critical: '#ef4444', // red
    High: '#f97316',     // orange
    Medium: '#eab308',   // yellow
    Low: '#3b82f6'       // blue
  };

  const severityData = [
    { name: 'Critical', count: severityBreakdown.Critical, color: SEVERITY_COLORS.Critical },
    { name: 'High', count: severityBreakdown.High, color: SEVERITY_COLORS.High },
    { name: 'Medium', count: severityBreakdown.Medium, color: SEVERITY_COLORS.Medium },
    { name: 'Low', count: severityBreakdown.Low, color: SEVERITY_COLORS.Low },
  ];

  const barChartColors = ['#ef4444', '#f97316', '#eab308', '#3b82f6'];

  // Format bytes for display
  const formatBytes = (bytes: number) => {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  const getSystemStatus = () => {
    if (!isCapturing) return { label: 'SNIFFER STOPPED', color: 'bg-slate-500 text-slate-300 border-slate-700' };
    if (severityBreakdown.Critical > 0) return { label: 'CRITICAL ALERT ACTIVE', color: 'bg-red-500/20 text-red-400 border-red-500/40 animate-pulse' };
    if (severityBreakdown.High > 0) return { label: 'THREAT ELEVATED', color: 'bg-orange-500/20 text-orange-400 border-orange-500/40' };
    return { label: 'SYSTEM NOMINAL', color: 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40' };
  };

  const systemStatus = getSystemStatus();

  return (
    <div className="space-y-6">
      {/* Simulation & Operations Controller Hero */}
      <div className="bg-slate-900/80 rounded-2xl border border-slate-800 p-5 flex flex-col md:flex-row md:items-center justify-between gap-4 shadow-xl">
        <div>
          <div className="flex items-center gap-3">
            <h2 className="font-display text-xl font-bold tracking-tight text-white">Security Operations Engine</h2>
            <span className={`text-[10px] font-mono font-semibold px-2.5 py-0.5 rounded-full border ${systemStatus.color}`}>
              {systemStatus.label}
            </span>
          </div>
          <p className="text-slate-400 text-xs mt-1 max-w-xl">
            Real-time interface packet monitoring engine. Dispatch virtual threat scenarios to run active signatures, analyze payloads with Gemini AI, and audit firewall blocks.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {/* Capture Controls */}
          {isCapturing ? (
            <button 
              id="stop-capture-btn"
              onClick={() => onControlCapture('stop')}
              className="flex items-center gap-2 bg-slate-800 hover:bg-slate-700 text-slate-100 rounded-lg py-2 px-3.5 text-xs font-semibold cursor-pointer border border-slate-700 transition"
            >
              <Square className="w-3.5 h-3.5 fill-slate-100" />
              <span>Stop Capture</span>
            </button>
          ) : (
            <button 
              id="start-capture-btn"
              onClick={() => onControlCapture('start')}
              className="flex items-center gap-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg py-2 px-3.5 text-xs font-semibold cursor-pointer border border-emerald-500 transition shadow-lg shadow-emerald-600/10"
            >
              <Play className="w-3.5 h-3.5 fill-white" />
              <span>Start Sniffer</span>
            </button>
          )}

          <button 
            id="clear-logs-btn"
            onClick={() => onControlCapture('clear_logs')}
            className="flex items-center gap-1.5 bg-slate-900 border border-slate-800 hover:bg-slate-850 text-slate-400 rounded-lg py-2 px-3 text-xs font-medium transition cursor-pointer"
            title="Clear all packet grids and alert counts"
          >
            <RefreshCcw className="w-3.5 h-3.5" />
            <span>Reset Logs</span>
          </button>
        </div>
      </div>

      {/* Top Threat Indicators Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Metric Card: Captured Packets */}
        <div className="p-5 bg-gradient-to-br from-slate-900/90 to-slate-950/90 rounded-2xl border border-slate-800/80 shadow-lg flex items-center justify-between">
          <div>
            <span className="text-[10px] uppercase font-mono tracking-wider text-slate-500">Packets Sniffed</span>
            <div className="text-2xl font-bold font-mono text-slate-100 mt-1.5 tracking-tight">
              {stats.totalPackets.toLocaleString()}
            </div>
            <div className="flex items-center gap-1 text-[11px] text-emerald-400 mt-1 font-mono">
              <TrendingUp className="w-3 h-3" />
              <span>~{isCapturing ? '3' : '0'} pkts/sec</span>
            </div>
          </div>
          <div className="w-10 h-10 rounded-xl bg-slate-800/60 border border-slate-700/50 flex items-center justify-center text-blue-400">
            <Radio className="w-5 h-5 animate-pulse" />
          </div>
        </div>

        {/* Metric Card: Total Transferred */}
        <div className="p-5 bg-gradient-to-br from-slate-900/90 to-slate-950/90 rounded-2xl border border-slate-800/80 shadow-lg flex items-center justify-between">
          <div>
            <span className="text-[10px] uppercase font-mono tracking-wider text-slate-500">Payload Monitored</span>
            <div className="text-2xl font-bold font-mono text-slate-100 mt-1.5 tracking-tight">
              {formatBytes(stats.totalBytes)}
            </div>
            <div className="text-[11px] text-slate-400 mt-1 font-mono">
              <span>Encapsulated Ethernet</span>
            </div>
          </div>
          <div className="w-10 h-10 rounded-xl bg-slate-800/60 border border-slate-700/50 flex items-center justify-center text-emerald-400">
            <Activity className="w-5 h-5" />
          </div>
        </div>

        {/* Metric Card: Alerts Dispatched */}
        <div className="p-5 bg-gradient-to-br from-slate-900/90 to-slate-950/90 rounded-2xl border border-slate-800/80 shadow-lg flex items-center justify-between relative overflow-hidden">
          {severityBreakdown.Critical + severityBreakdown.High > 0 && (
            <div className="absolute top-0 right-0 w-12 h-12 bg-red-600/10 rounded-full blur-lg pointer-events-none" />
          )}
          <div>
            <span className="text-[10px] uppercase font-mono tracking-wider text-slate-500">Security Violations</span>
            <div className="text-2xl font-bold font-mono text-slate-100 mt-1.5 tracking-tight flex items-center gap-2">
              <span className={alerts.length > 0 ? 'text-rose-500' : 'text-slate-200'}>
                {alerts.length}
              </span>
            </div>
            <div className="text-[11px] text-slate-400 mt-1 font-mono flex items-center gap-1.5">
              <span className="text-red-400 font-semibold">{severityBreakdown.Critical} Crit</span>
              <span>•</span>
              <span className="text-orange-400 font-semibold">{severityBreakdown.High} High</span>
            </div>
          </div>
          <div className={`w-10 h-10 rounded-xl flex items-center justify-center border transition-all ${
            alerts.length > 0 ? 'bg-rose-950/30 border-rose-800/50 text-rose-400' : 'bg-slate-800/60 border-slate-700/50 text-slate-400'
          }`}>
            <ShieldAlert className="w-5 h-5" />
          </div>
        </div>

        {/* Metric Card: Firewall Blocks */}
        <div className="p-5 bg-gradient-to-br from-slate-900/90 to-slate-950/90 rounded-2xl border border-slate-800/80 shadow-lg flex items-center justify-between">
          <div>
            <span className="text-[10px] uppercase font-mono tracking-wider text-slate-500">Firewall Isolations</span>
            <div className="text-2xl font-bold font-mono text-slate-100 mt-1.5 tracking-tight">
              {blockedCount} IP{blockedCount !== 1 ? 's' : ''}
            </div>
            <div className="text-[11px] text-slate-400 mt-1 font-mono">
              <span className="text-emerald-400">Automated Rules Active</span>
            </div>
          </div>
          <div className="w-10 h-10 rounded-xl bg-slate-800/60 border border-slate-700/50 flex items-center justify-center text-amber-500">
            <Server className="w-5 h-5" />
          </div>
        </div>
      </div>

      {/* Radar Map & Attack Scenario Launcher */}
      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        {/* Dynamic Threat Globe Visualizer */}
        <div className="lg:col-span-3">
          <RadarThreatMap recentAlerts={alerts} />
        </div>

        {/* Attack Scenario Interactive Panel */}
        <div className="bg-slate-900/80 rounded-2xl border border-slate-800 p-5 shadow-2xl flex flex-col justify-between">
          <div>
            <h3 className="font-display text-sm font-semibold text-slate-100 tracking-wider uppercase mb-1 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-rose-500" />
              Scenario Simulator
            </h3>
            <p className="text-[11px] text-slate-400 mb-4 font-sans leading-relaxed">
              Launch targeted mock packet streams against our internal network servers to test signature response filters and view alert escalation.
            </p>

            <div className="space-y-2.5">
              <button
                onClick={() => onTriggerSimulate('syn_flood')}
                className="w-full text-left bg-slate-950 hover:bg-rose-950/20 text-slate-300 hover:text-rose-400 py-2 px-3 rounded-lg text-xs font-mono border border-slate-800 hover:border-rose-900/40 transition flex items-center justify-between group cursor-pointer"
              >
                <span>DDoS TCP SYN Flood</span>
                <ArrowRight className="w-3.5 h-3.5 opacity-0 group-hover:opacity-100 group-hover:translate-x-1 transition-all" />
              </button>
              
              <button
                onClick={() => onTriggerSimulate('port_scan')}
                className="w-full text-left bg-slate-950 hover:bg-orange-950/20 text-slate-300 hover:text-orange-400 py-2 px-3 rounded-lg text-xs font-mono border border-slate-800 hover:border-orange-900/40 transition flex items-center justify-between group cursor-pointer"
              >
                <span>TCP Port Scan Sweep</span>
                <ArrowRight className="w-3.5 h-3.5 opacity-0 group-hover:opacity-100 group-hover:translate-x-1 transition-all" />
              </button>

              <button
                onClick={() => onTriggerSimulate('sqli')}
                className="w-full text-left bg-slate-950 hover:bg-red-950/20 text-slate-300 hover:text-red-400 py-2 px-3 rounded-lg text-xs font-mono border border-slate-800 hover:border-red-900/40 transition flex items-center justify-between group cursor-pointer"
              >
                <span>SQL Injection Payload</span>
                <ArrowRight className="w-3.5 h-3.5 opacity-0 group-hover:opacity-100 group-hover:translate-x-1 transition-all" />
              </button>

              <button
                onClick={() => onTriggerSimulate('dns_tunnel')}
                className="w-full text-left bg-slate-950 hover:bg-amber-950/20 text-slate-300 hover:text-amber-400 py-2 px-3 rounded-lg text-xs font-mono border border-slate-800 hover:border-amber-900/40 transition flex items-center justify-between group cursor-pointer"
              >
                <span>DNS Channel Tunneling</span>
                <ArrowRight className="w-3.5 h-3.5 opacity-0 group-hover:opacity-100 group-hover:translate-x-1 transition-all" />
              </button>

              <button
                onClick={() => onTriggerSimulate('arp_spoof')}
                className="w-full text-left bg-slate-950 hover:bg-slate-800 text-slate-300 hover:text-slate-100 py-2 px-3 rounded-lg text-xs font-mono border border-slate-800 hover:border-slate-700 transition flex items-center justify-between group cursor-pointer"
              >
                <span>ARP Spoofing Broadcast</span>
                <ArrowRight className="w-3.5 h-3.5 opacity-0 group-hover:opacity-100 group-hover:translate-x-1 transition-all" />
              </button>
            </div>
          </div>

          <div className="mt-4 pt-4 border-t border-slate-800/80 text-[10px] text-slate-500 font-mono text-center select-none">
            SCAPY ENGINE SIMULATION CORE
          </div>
        </div>
      </div>

      {/* Visual Analytics Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Main Charts area */}
        <div className="lg:col-span-2 bg-slate-900/80 rounded-2xl border border-slate-800 p-5 shadow-2xl space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="font-display text-sm font-semibold text-slate-100 uppercase tracking-wider">
              Network Analytics Engine
            </h3>
            <div className="flex bg-slate-950 p-1 rounded-lg border border-slate-800">
              <button 
                onClick={() => setActiveMetricTab('throughput')}
                className={`py-1 px-3.5 rounded-md text-[10px] font-mono font-medium transition cursor-pointer ${
                  activeMetricTab === 'throughput' ? 'bg-slate-800 text-teal-400 shadow' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Bandwidth Logs
              </button>
              <button 
                onClick={() => setActiveMetricTab('severity')}
                className={`py-1 px-3.5 rounded-md text-[10px] font-mono font-medium transition cursor-pointer ${
                  activeMetricTab === 'severity' ? 'bg-slate-800 text-rose-400 shadow' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Threats Breakdown
              </button>
              <button 
                onClick={() => setActiveMetricTab('protocols')}
                className={`py-1 px-3.5 rounded-md text-[10px] font-mono font-medium transition cursor-pointer ${
                  activeMetricTab === 'protocols' ? 'bg-slate-800 text-blue-400 shadow' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Protocol Composition
              </button>
            </div>
          </div>

          <div className="h-[220px] w-full flex items-center justify-center">
            {activeMetricTab === 'throughput' && (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={nidsStatus?.throughputHistory || []} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                  <defs>
                    <linearGradient id="colorBandwidth" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#14b8a6" stopOpacity={0.25}/>
                      <stop offset="95%" stopColor="#14b8a6" stopOpacity={0}/>
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" opacity={0.3} />
                  <XAxis dataKey="time" stroke="#64748b" fontSize={9} />
                  <YAxis stroke="#64748b" fontSize={9} />
                  <ChartTooltip 
                    contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: 8 }}
                    labelClassName="text-slate-400 font-mono text-xs"
                    itemStyle={{ color: '#14b8a6', fontFamily: 'JetBrains Mono', fontSize: 11 }}
                  />
                  <Area type="monotone" dataKey="bandwidthKbps" stroke="#14b8a6" strokeWidth={2} fillOpacity={1} fill="url(#colorBandwidth)" name="Throughput (Kbps)" />
                </AreaChart>
              </ResponsiveContainer>
            )}

            {activeMetricTab === 'severity' && (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" opacity={0.3} />
                  <XAxis dataKey="name" stroke="#64748b" fontSize={10} />
                  <YAxis stroke="#64748b" fontSize={10} />
                  <ChartTooltip 
                    contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: 8 }}
                    itemStyle={{ fontFamily: 'monospace', fontSize: 11 }}
                  />
                  <Bar dataKey="count" name="Violations Count" radius={[4, 4, 0, 0]}>
                    {severityData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}

            {activeMetricTab === 'protocols' ? (
              pieData.length > 0 ? (
                <div className="flex items-center justify-around w-full">
                  <div className="w-[180px] h-[180px]">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={pieData}
                          cx="50%"
                          cy="50%"
                          innerRadius={50}
                          outerRadius={75}
                          paddingAngle={2}
                          dataKey="value"
                        >
                          {pieData.map((entry, index) => (
                            <Cell key={`cell-${index}`} fill={barChartColors[index % barChartColors.length]} />
                          ))}
                        </Pie>
                        <ChartTooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: 8 }} />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>
                  <div className="space-y-1.5 font-mono text-[10px]">
                    {pieData.map((p, idx) => (
                      <div key={p.name} className="flex items-center gap-2">
                        <span className="w-2.5 h-2.5 rounded-full inline-block" style={{ backgroundColor: barChartColors[idx % barChartColors.length] }} />
                        <span className="font-semibold text-slate-300">{p.name}:</span>
                        <span className="text-slate-400">{p.value} pkts</span>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="text-xs text-slate-500 font-mono">Insufficient capture metrics, awaiting packet stream...</div>
              )
            ) : null}
          </div>
        </div>

        {/* Live Active Warnings Terminal */}
        <div className="bg-slate-900/80 rounded-2xl border border-slate-800 p-5 shadow-2xl flex flex-col h-[330px]">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3 mb-3 shrink-0">
            <h3 className="font-display text-sm font-semibold text-slate-100 uppercase tracking-wider flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-rose-500 animate-pulse" />
              Live SOC Alert Feed
            </h3>
            <span className="bg-rose-500/10 text-rose-400 text-[10px] font-mono px-2 py-0.5 rounded border border-rose-900/30">
              {alerts.length} ACTIVE
            </span>
          </div>

          <div className="flex-1 overflow-y-auto space-y-2.5 pr-1">
            {alerts.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-center p-4">
                <Radio className="w-8 h-8 text-slate-600 animate-pulse mb-2" />
                <p className="text-xs text-slate-400 font-medium">Awaiting security anomalies...</p>
                <p className="text-[10px] text-slate-500 mt-1">Simulate an attack model above to live-trigger.</p>
              </div>
            ) : (
              alerts.map((a) => {
                const badgeColor = 
                  a.severity === 'Critical' ? 'bg-red-500/20 text-red-400 border-red-500/40' :
                  a.severity === 'High' ? 'bg-orange-500/20 text-orange-400 border-orange-500/40' :
                  a.severity === 'Medium' ? 'bg-yellow-500/20 text-yellow-400 border-yellow-500/40' :
                  'bg-blue-500/20 text-blue-400 border-blue-500/40';

                return (
                  <div 
                    key={a.id} 
                    onClick={() => onSelectAlert(a)}
                    className="p-3 bg-slate-950 hover:bg-slate-900/90 rounded-xl border border-slate-800/80 hover:border-slate-700 cursor-pointer transition flex flex-col gap-1.5 shadow"
                  >
                    <div className="flex items-center justify-between gap-1.5 select-none">
                      <span className="text-[11px] font-bold text-slate-200 truncate pr-1">
                        {a.ruleName}
                      </span>
                      <span className={`text-[9px] px-2 py-0.5 rounded-full border shrink-0 font-bold ${badgeColor}`}>
                        {a.severity}
                      </span>
                    </div>

                    <div className="flex justify-between items-center text-[10px] text-slate-400 font-mono">
                      <span>{a.srcIp} → {a.destIp}</span>
                      <span className="text-[9px] text-slate-500">
                        {new Date(a.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                      </span>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
