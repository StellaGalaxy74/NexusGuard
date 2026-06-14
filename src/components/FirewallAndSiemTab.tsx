import { useState, useEffect, FormEvent } from 'react';
import { Shield, ShieldAlert, Cpu, Trash2, Plus, Terminal, RefreshCw, Send, Check } from 'lucide-react';
import { FirewallRule, SIEMConfig } from '../types';

interface FirewallSiemProps {
  firewallRules: FirewallRule[];
  siemConfig: SIEMConfig;
  onAddFirewall: (rule: Partial<FirewallRule>) => void;
  onDeleteFirewall: (id: string) => void;
  onUpdateSiem: (config: SIEMConfig) => void;
  userRole: string;
}

export default function FirewallAndSiemTab({
  firewallRules,
  siemConfig,
  onAddFirewall,
  onDeleteFirewall,
  onUpdateSiem,
  userRole
}: FirewallSiemProps) {
  const [showAddFw, setShowAddFw] = useState(false);
  const [blockedIp, setBlockedIp] = useState('');
  const [reason, setReason] = useState('');
  const [blockType, setBlockType] = useState<'temporary' | 'permanent'>('temporary');

  // SIEM Config States
  const [siemEnabled, setSiemEnabled] = useState(siemConfig.enabled);
  const [siemHost, setSiemHost] = useState(siemConfig.host);
  const [siemPort, setSiemPort] = useState(String(siemConfig.port));
  const [siemFormat, setSiemFormat] = useState<'syslog' | 'json' | 'cef'>(siemConfig.format);
  const [siemSystem, setSiemSystem] = useState<'Elastic' | 'Wazuh' | 'Splunk' | 'QRadar' | 'Generic'>(siemConfig.system);
  
  const [configSaved, setConfigSaved] = useState(false);
  const [forwardedLogs, setForwardedLogs] = useState<any[]>([]);

  const isReadOnly = userRole === 'Viewer';

  // Fetch live forwarded events from backend
  const fetchForwardedLogs = async () => {
    try {
      const res = await fetch('/api/siem/fowarded');
      if (res.ok) {
        const data = await res.json();
        setForwardedLogs(data);
      }
    } catch (err) {
      console.error('Error fetching syslog simulation logs:', err);
    }
  };

  useEffect(() => {
    fetchForwardedLogs();
    const interval = setInterval(fetchForwardedLogs, 3000); // Poll forwardings list
    return () => clearInterval(interval);
  }, []);

  const handleFirewallSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!blockedIp.trim()) return;

    onAddFirewall({
      blockedIp: blockedIp.trim(),
      reason: reason || 'Manual threat mitigation command by SOC Engineer.',
      type: blockType,
      expiresAt: blockType === 'temporary' ? new Date(Date.now() + 1800000).toISOString() : undefined // 30 mins
    });

    setBlockedIp('');
    setReason('');
    setShowAddFw(false);
  };

  const handleSiemSave = (e: FormEvent) => {
    e.preventDefault();
    onUpdateSiem({
      enabled: siemEnabled,
      host: siemHost,
      port: Number(siemPort) || 514,
      format: siemFormat,
      system: siemSystem
    });

    setConfigSaved(true);
    setTimeout(() => setConfigSaved(false), 3000);
  };

  const getLogFormattedString = (item: any) => {
    const raw = item.event;
    if (siemFormat === 'json') {
      return JSON.stringify(raw, null, 2);
    } else if (siemFormat === 'cef') {
      return `CEF:0|EnterpriseNIDS|DetectionEngine|4.0|100|${raw.rule_matched}|${raw.severity === 'Critical' ? '10' : raw.severity === 'High' ? '8' : '5'}|src=${raw.source_ip} dst=${raw.destination_ip} msg=${raw.description}`;
    } else {
      // standard RFC 5424 Syslog
      const pri = raw.severity === 'Critical' ? '11' : raw.severity === 'High' ? '12' : '14';
      return `<${pri}>1 ${raw.timestamp} nids-sensor-01 - - - [meta system="${siemSystem}"] Source: ${raw.source_ip} Target: ${raw.destination_ip} Alert: ${raw.rule_matched}`;
    }
  };

  return (
    <div className="space-y-6">
      {/* Grid of Firewall rules on Left and SIEM configuration on Right */}
      <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">
        {/* Firewall Isolations Panel */}
        <div className="lg:col-span-3 bg-slate-900/80 rounded-2xl border border-slate-800 p-5 shadow-2xl flex flex-col justify-between space-y-4">
          <div className="border-b border-slate-800 pb-3 flex items-center justify-between">
            <div>
              <h3 className="font-display text-sm font-semibold text-slate-100 uppercase tracking-wider flex items-center gap-2">
                <Shield className="w-4 h-4 text-emerald-500" />
                Active Firewall Blocks Table
              </h3>
              <p className="text-slate-400 text-xs mt-0.5">
                Current malicious IP networks currently filtered at active ethernet gateways.
              </p>
            </div>

            {!isReadOnly && (
              <button
                id="toggle-add-fw-btn"
                onClick={() => setShowAddFw(!showAddFw)}
                className="flex items-center gap-1 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg py-1.5 px-3 text-xs font-semibold cursor-pointer border border-emerald-500 transition"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Enforce Block</span>
              </button>
            )}
          </div>

          {/* Add Firewall IP Form */}
          {showAddFw && (
            <form onSubmit={handleFirewallSubmit} className="bg-slate-950 p-4 rounded-xl border border-emerald-900/30 space-y-3.5">
              <h4 className="text-xs font-bold text-slate-200 uppercase font-mono">Quarantine Host Configuration</h4>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-[9px] font-mono uppercase text-slate-500 block mb-1">Target Attacker IP</label>
                  <input
                    id="fw-ip-input"
                    type="text"
                    required
                    placeholder="e.g. 195.12.54.21"
                    value={blockedIp}
                    onChange={(e) => setBlockedIp(e.target.value)}
                    className="w-full bg-slate-900 text-slate-200 px-3 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-emerald-500 focus:outline-none font-mono"
                  />
                </div>

                <div>
                  <label className="text-[9px] font-mono uppercase text-slate-500 block mb-1">Blacklist Expiry</label>
                  <select
                    id="fw-type-select"
                    value={blockType}
                    onChange={(e) => setBlockType(e.target.value as 'temporary' | 'permanent')}
                    className="w-full bg-slate-900 text-slate-200 px-2 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-emerald-500 focus:outline-none"
                  >
                    <option value="temporary">Temporary Block (30 Mins)</option>
                    <option value="permanent">Permanent Firewall Rule</option>
                  </select>
                </div>

                <div className="col-span-2">
                  <label className="text-[9px] font-mono uppercase text-slate-500 block mb-1">Reason for block</label>
                  <input
                    id="fw-reason-input"
                    type="text"
                    required
                    placeholder="e.g. SQL Injection scan sweep signature match"
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    className="w-full bg-slate-900 text-slate-200 px-3 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-emerald-500 focus:outline-none"
                  />
                </div>
              </div>

              <div className="flex justify-end gap-2 text-xs">
                <button
                  id="cancel-add-fw-btn"
                  type="button"
                  onClick={() => setShowAddFw(false)}
                  className="bg-slate-900 hover:bg-slate-850 text-slate-400 py-1 px-3 border border-slate-800 rounded-md transition cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  id="submit-add-fw-btn"
                  type="submit"
                  className="bg-emerald-600 hover:bg-emerald-500 text-white py-1 px-3.5 border border-emerald-500 rounded-md font-semibold transition cursor-pointer"
                >
                  Deploy Rule
                </button>
              </div>
            </form>
          )}

          {/* List of blocked IPs */}
          <div className="flex-1 overflow-x-auto min-h-[220px]">
            {firewallRules.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-center p-6 text-slate-500">
                <Shield className="w-8 h-8 text-slate-700 mb-2" />
                <p className="text-xs">No active IPs blacklisted at firewall gateways.</p>
              </div>
            ) : (
              <table className="w-full border-collapse text-left text-xs text-slate-300">
                <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 text-[10px] uppercase font-mono select-none">
                  <tr>
                    <th className="py-2.5 px-4 font-semibold">Blocked Attacker IP</th>
                    <th className="py-2.5 px-3 font-semibold">Incident Details</th>
                    <th className="py-2.5 px-3 font-semibold">Lock Age</th>
                    <th className="py-2.5 px-3 font-semibold">Expiration</th>
                    {!isReadOnly && <th className="py-2.5 px-4 font-semibold text-center">Unblock</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/50">
                  {firewallRules.map((fw) => (
                    <tr key={fw.id} className="hover:bg-slate-850/20 transition">
                      <td className="py-2.5 px-4 font-mono font-bold text-rose-400">{fw.blockedIp}</td>
                      <td className="py-2.5 px-3 text-slate-400">{fw.reason}</td>
                      <td className="py-2.5 px-3 text-[10px] text-slate-500 font-mono">
                        {new Date(fw.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                      </td>
                      <td className="py-2.5 px-3 select-none">
                        <span className={`text-[9px] font-mono px-2 py-0.5 rounded font-semibold ${
                          fw.type === 'permanent' ? 'bg-red-950/30 text-red-400 border border-red-900/45' : 'bg-amber-950/30 text-amber-400 border border-amber-900/45'
                        }`}>
                          {fw.type === 'permanent' ? 'PERMANENT' : '15m EXPIRED'}
                        </span>
                      </td>
                      {!isReadOnly && (
                        <td className="py-2.5 px-4 text-center select-none">
                          <button
                            id={`delete-fw-rule-btn-${fw.id}`}
                            onClick={() => onDeleteFirewall(fw.id)}
                            className="text-slate-500 hover:text-emerald-400 transition p-1 cursor-pointer"
                            title="Remove IP hold and lift quarantine"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>

        {/* SIEM integration Settings on Right */}
        <div className="lg:col-span-2 bg-slate-900/80 rounded-2xl border border-slate-800 p-5 shadow-2xl space-y-4">
          <div className="border-b border-slate-800 pb-3">
            <h3 className="font-display text-sm font-semibold text-slate-100 uppercase tracking-wider flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-indigo-400" />
              Unified SIEM Sync Configuration
            </h3>
            <p className="text-slate-400 text-xs mt-0.5">
              Sync security alert syslog records into central enterprise hubs.
            </p>
          </div>

          <form onSubmit={handleSiemSave} className="space-y-3">
            <div className="flex items-center justify-between py-1 bg-slate-950 px-3.5 py-2 rounded-xl border border-slate-805/50 border-slate-800/80">
              <label htmlFor="siem-enable" className="text-xs text-slate-300 font-mono select-none cursor-pointer">
                SIEM Relay Active
              </label>
              <input
                id="siem-enable"
                type="checkbox"
                checked={siemEnabled}
                onChange={(e) => setSiemEnabled(e.target.checked)}
                className="rounded border-slate-800 bg-slate-950 text-indigo-600 focus:ring-indigo-500/20"
              />
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div className="col-span-2">
                <label className="text-[9px] font-mono uppercase text-slate-500 block mb-1">SIEM Syslog Server IP</label>
                <input
                  id="siem-host-input"
                  type="text"
                  required
                  value={siemHost}
                  onChange={(e) => setSiemHost(e.target.value)}
                  className="w-full bg-slate-950 text-slate-200 px-3 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none font-mono"
                />
              </div>

              <div>
                <label className="text-[9px] font-mono uppercase text-slate-500 block mb-1">UDP Port</label>
                <input
                  id="siem-port-input"
                  type="text"
                  required
                  value={siemPort}
                  onChange={(e) => setSiemPort(e.target.value)}
                  className="w-full bg-slate-950 text-slate-200 px-2 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none font-mono"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="text-[9px] font-mono uppercase text-slate-500 block mb-1">Log Schema Format</label>
                <select
                  id="siem-format-select"
                  value={siemFormat}
                  onChange={(e) => setSiemFormat(e.target.value as any)}
                  className="w-full bg-slate-950 text-slate-200 px-2 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none"
                >
                  <option value="json">Raw JSON Telemetry</option>
                  <option value="syslog">Standard Syslog (RFC5424)</option>
                  <option value="cef">Common Event Format (CEF)</option>
                </select>
              </div>

              <div>
                <label className="text-[9px] font-mono uppercase text-slate-500 block mb-1">Target Engine System</label>
                <select
                  id="siem-system-select"
                  value={siemSystem}
                  onChange={(e) => setSiemSystem(e.target.value as any)}
                  className="w-full bg-slate-950 text-slate-200 px-2 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none"
                >
                  <option value="Elastic">Elastic SIEM Stack</option>
                  <option value="Wazuh">Wazuh Host Agent</option>
                  <option value="Splunk">Splunk Enterprise Sec</option>
                  <option value="QRadar">IBM QRadar Engine</option>
                  <option value="Generic">Generic RFC Daemon</option>
                </select>
              </div>
            </div>

            <button
              id="save-siem-btn"
              type="submit"
              className="w-full py-1.5 mt-2 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer border transition duration-200 bg-indigo-600 hover:bg-indigo-500 text-white border-indigo-500"
            >
              {configSaved ? (
                <>
                  <Check className="w-3.5 h-3.5" />
                  <span>Parameters Saved</span>
                </>
              ) : (
                <>
                  <Send className="w-3.5 h-3.5" />
                  <span>Register SIEM Sync</span>
                </>
              )}
            </button>
          </form>
        </div>
      </div>

      {/* Centralized Syslog Live Auditor Terminal */}
      <div className="bg-slate-900/80 rounded-2xl border border-slate-800 p-5 shadow-2xl flex flex-col h-[280px]">
        <div className="flex items-center gap-2 border-b border-slate-850 pb-2.5 mb-3 shrink-0">
          <Terminal className="w-4 h-4 text-indigo-400" />
          <h3 className="font-display text-xs font-bold text-slate-300 uppercase tracking-widest">
            SIEM Log Output Event Stream
          </h3>
        </div>

        <div className="flex-1 overflow-y-auto bg-slate-950 p-4 rounded-xl border border-slate-850 font-mono text-[11px] text-teal-300/85 space-y-2 leading-relaxed">
          {forwardedLogs.length === 0 ? (
            <div className="h-full flex items-center justify-center text-slate-500 italic select-none">
              Awaiting security incident triggers to forward pcap raw streams...
            </div>
          ) : (
            forwardedLogs.map((item, idx) => (
              <div key={idx} className="border-b border-slate-900/60 pb-2 flex flex-col gap-1">
                <div className="flex items-center gap-2 text-slate-500 text-[10px]">
                  <span>[SIEM RELAY OUT]</span>
                  <span>{new Date(item.timestamp).toLocaleTimeString()}</span>
                  <span className="text-indigo-400">Target Host: {siemConfig.host}:{siemConfig.port} ({item.system})</span>
                </div>
                <pre className="whitespace-pre-wrap select-all font-mono text-[10.5px]">
                  {getLogFormattedString(item)}
                </pre>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
