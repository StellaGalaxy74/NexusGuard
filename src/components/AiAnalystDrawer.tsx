import { useState, useEffect } from 'react';
import { 
  X, AlertOctagon, HelpCircle, Shield, 
  CheckCircle, ArrowRight, Sparkles, Cpu, AlertTriangle 
} from 'lucide-react';
import { Alert, FirewallRule, UserRole } from '../types';

interface AiAnalystDrawerProps {
  alert: Alert | null;
  onClose: () => void;
  onBlockIp: (ip: string, reason: string) => void;
  onUpdateStatus: (id: string, status: 'mitigated' | 'false_positive' | 'investigating') => void;
  firewallRules: FirewallRule[];
  userRole: UserRole;
}

export default function AiAnalystDrawer({
  alert,
  onClose,
  onBlockIp,
  onUpdateStatus,
  firewallRules,
  userRole
}: AiAnalystDrawerProps) {
  const [aiReport, setAiReport] = useState<string>('');
  const [loadingAi, setLoadingAi] = useState(false);
  const [aiMode, setAiMode] = useState<'ai' | 'local'>('ai');

  // Clear previous AI summaries when selected alert changes
  useEffect(() => {
    setAiReport('');
  }, [alert]);

  if (!alert) return null;

  const isBlocked = firewallRules.some(r => r.blockedIp === alert.srcIp);
  const isReadOnly = userRole === 'Viewer';

  const handleBlockClick = () => {
    if (isBlocked || isReadOnly) return;
    onBlockIp(alert.srcIp, `Mitigation for NIDS alert: "${alert.ruleName}"`);
  };

  const handleConsultAi = async () => {
    setLoadingAi(true);
    setAiReport('');
    
    try {
      const response = await fetch('/api/gemini/analyze-alert', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ alertId: alert.id }),
      });

      if (response.ok) {
        const data = await response.json();
        setAiReport(data.analysis || 'Analysis response blank.');
        setAiMode(data.mode || 'ai');
      } else {
        const errData = await response.json();
        setAiReport(`### Connectivity Issue\n\nFailed to invoke Gemini Security analyst: ${errData.error || 'Server returned invalid response.'}`);
        setAiMode('local');
      }
    } catch (err: any) {
      setAiReport(`### Request Timeout\n\nCould not query local AI backend. Error: ${err.message || 'Check connection status.'}`);
      setAiMode('local');
    } finally {
      setLoadingAi(false);
    }
  };

  const severityStyles = () => {
    switch (alert.severity) {
      case 'Critical': return 'bg-red-500/10 text-red-400 border-red-500/25';
      case 'High': return 'bg-orange-500/10 text-orange-400 border-orange-500/25';
      case 'Medium': return 'bg-yellow-500/10 text-yellow-400 border-yellow-500/25';
      default: return 'bg-blue-500/10 text-blue-400 border-blue-500/25';
    }
  };

  // Bespoke light Markdown renderer for perfect styling inside React JSX without external parser package crashes
  const renderMarkdown = (text: string) => {
    if (!text) return null;
    const lines = text.split('\n');
    return lines.map((line, i) => {
      // Headers
      if (line.startsWith('### ')) {
        return <h4 key={i} className="text-sm font-bold text-slate-100 font-display uppercase tracking-wider mt-5 mb-2 border-l-2 border-indigo-400 pl-2.5">{line.substring(4)}</h4>;
      }
      if (line.startsWith('## ')) {
        return <h3 key={i} className="text-base font-bold text-slate-100 font-display mt-6 mb-2">{line.substring(3)}</h3>;
      }
      if (line.startsWith('# ')) {
        return <h2 key={i} className="text-lg font-black text-slate-100 font-display mt-6 mb-3">{line.substring(2)}</h2>;
      }
      // Bullet items
      if (line.startsWith('- ') || line.startsWith('* ')) {
        return <li key={i} className="text-slate-300 ml-4 list-disc pl-1 py-0.5 text-xs font-sans leading-relaxed">{line.substring(2)}</li>;
      }
      if (/^\s*\d+\.\s+/.test(line)) {
        return <li key={i} className="text-slate-300 ml-5 list-decimal pl-1 py-1.5 text-xs font-sans leading-relaxed">{line.replace(/^\s*\d+\.\s+/, '')}</li>;
      }
      // Bold text replacements **bold**
      if (line.includes('**')) {
        const parts = line.split('**');
        return (
          <p key={i} className="text-slate-300 text-xs font-sans mb-2 leading-relaxed">
            {parts.map((part, idx) => idx % 2 === 1 ? <strong key={idx} className="text-teal-400 font-semibold">{part}</strong> : part)}
          </p>
        );
      }
      // Code blocks start indicator
      if (line.startsWith('```')) {
        return null; // Skip code formatting tags, handle code style below
      }
      // Normal Line
      if (line.trim() === '') return <div key={i} className="h-2" />;
      return <p key={i} className="text-slate-300 text-xs font-sans mb-1.5 leading-relaxed">{line}</p>;
    });
  };

  return (
    <div className="fixed inset-y-0 right-0 w-full max-w-lg bg-slate-950/95 border-l border-slate-800 shadow-2xl z-50 flex flex-col h-full overflow-hidden transition-all duration-300">
      {/* Header and Close */}
      <div className="bg-slate-900 border-b border-slate-850 px-4.5 py-4 flex items-center justify-between shrink-0 select-none">
        <div className="flex items-center gap-2">
          <AlertOctagon className="w-5 h-5 text-rose-500" />
          <h3 className="font-display text-sm font-bold tracking-wider uppercase text-slate-100">
            Incident Triage Board
          </h3>
        </div>
        <button
          onClick={onClose}
          className="text-slate-400 hover:text-white transition p-1.5 hover:bg-slate-800 rounded-lg cursor-pointer"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      {/* Content wrapper */}
      <div className="flex-1 overflow-y-auto p-5 space-y-5">
        
        {/* Core alert identification card */}
        <div className="p-4 rounded-xl border border-slate-800/80 bg-slate-900/40 relative overflow-hidden space-y-3 shadow">
          <div className="flex justify-between items-start select-none">
            <span className="text-[10px] uppercase font-mono tracking-wider text-slate-400">Security Exception</span>
            <span className={`text-[9px] px-2.5 py-0.5 rounded-full border font-bold ${severityStyles()}`}>
              {alert.severity}
            </span>
          </div>

          <h2 className="text-sm font-black font-display text-slate-200 tracking-wide mt-2">{alert.ruleName}</h2>
          <p className="text-slate-400 text-[11px] leading-relaxed">{alert.description}</p>

          <table className="w-full font-mono text-[10px] text-slate-400 divide-y divide-slate-850/50 mt-1 select-none">
            <tbody>
              <tr>
                <td className="py-1.5 text-slate-500 uppercase font-semibold">Attacker IP</td>
                <td className="py-1.5 text-slate-200 font-bold select-all">{alert.srcIp}:{alert.srcPort}</td>
              </tr>
              <tr>
                <td className="py-1.5 text-slate-500 uppercase font-semibold">Victim / Target</td>
                <td className="py-1.5 text-slate-200">{alert.destIp}:{alert.destPort}</td>
              </tr>
              <tr>
                <td className="py-1.5 text-slate-500 uppercase font-semibold">Protocol</td>
                <td className="py-1.5 text-slate-200">{alert.protocol}</td>
              </tr>
              <tr>
                <td className="py-1.5 text-slate-500 uppercase font-semibold">Incident status</td>
                <td className="py-1.5">
                  <span className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase ${
                    alert.status === 'mitigated' ? 'bg-emerald-950/40 text-emerald-400 border border-emerald-900/50' : 
                    alert.status === 'investigating' ? 'bg-yellow-950/40 text-yellow-400 border border-yellow-905/50' : 
                    'bg-rose-950/40 text-rose-400 border border-rose-900/50'
                  }`}>
                    {alert.status}
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        {/* Captured Network payload snippet */}
        <div className="space-y-1.5">
          <span className="text-[10px] uppercase text-slate-500 font-semibold tracking-wide select-none">Inbound Packet Payload Stream</span>
          <pre className="w-full bg-slate-1000/95 bg-slate-950 p-3 rounded-xl border border-slate-800 text-[11px] text-teal-300 font-mono overflow-x-auto select-all max-h-[120px] overflow-y-auto leading-relaxed whitespace-pre-wrap">
            {alert.payloadSnippet || '[Empty Handshake Packet Header Only]'}
          </pre>
        </div>

        {/* Action Panel controls */}
        {!isReadOnly && (
          <div className="space-y-2.5 pt-1">
            <span className="text-[10px] uppercase text-slate-500 font-semibold tracking-wide block select-none">Mitigation Playbook Actions</span>
            
            <div className="flex gap-2 text-xs font-mono">
              <button
                id="drawer-block-ip-btn"
                disabled={isBlocked}
                onClick={handleBlockClick}
                className={`flex-1 py-2 rounded-lg font-semibold flex items-center justify-center gap-1.5 cursor-pointer border transition ${
                  isBlocked 
                    ? 'bg-slate-900 text-slate-500 border-slate-800/80 cursor-not-allowed'
                    : 'bg-red-950/45 text-red-400 hover:bg-red-900/20 border-red-900/40'
                }`}
              >
                <Shield className="w-4 h-4" />
                <span>{isBlocked ? 'IP Block Active' : 'Block Host IP'}</span>
              </button>

              <button
                id="drawer-resolve-alert-btn"
                disabled={alert.status === 'mitigated'}
                onClick={() => onUpdateStatus(alert.id, 'mitigated')}
                className="flex-1 bg-emerald-950/45 text-emerald-400 hover:bg-emerald-900/20 rounded-lg py-2 font-semibold flex items-center justify-center gap-1.5 border border-emerald-900/40 cursor-pointer disabled:opacity-40 transition"
              >
                <CheckCircle className="w-4 h-4" />
                <span>Mitigate Incident</span>
              </button>
            </div>
          </div>
        )}

        {/* Gemini AI Expert analyst module trigger */}
        <div className="pt-2 border-t border-slate-850 space-y-4">
          <div className="flex items-center justify-between">
            <span className="text-[10px] uppercase text-slate-500 font-semibold tracking-wide select-none">SOC AI Analyst Advisor</span>
            
            <button
              id="consult-gemini-btn"
              disabled={loadingAi}
              onClick={handleConsultAi}
              className="flex items-center gap-1.5 bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-550 hover:to-indigo-550 text-white rounded-lg py-1.5 px-3.5 text-[11px] font-bold cursor-pointer border border-indigo-500/30 transition shadow shadow-indigo-600/20 disabled:opacity-60"
            >
              <Sparkles className="w-3.5 h-3.5 animate-pulse" />
              <span>{loadingAi ? 'Analyzing Packet...' : 'Consult Gemini AI'}</span>
            </button>
          </div>

          {/* AI generated markdown outcome screen */}
          {loadingAi && (
            <div className="bg-slate-900/50 p-6 rounded-xl border border-indigo-900/20 flex flex-col items-center justify-center text-center space-y-2.5">
              <Cpu className="w-8 h-8 text-indigo-400 animate-spin" />
              <div className="text-xs text-slate-300 font-medium font-mono select-none">GEMINI CONSULTING INCIDENT PLAYBOOK...</div>
              <p className="text-[10px] text-slate-500 max-w-xs">{alert.ruleName} signature vector being decompiled.</p>
            </div>
          )}

          {aiReport && (
            <div className="bg-slate-950 p-4.5 rounded-xl border border-indigo-950 text-left font-mono">
              <div className="flex justify-between items-center bg-indigo-950/20 px-3 py-1.5 rounded border border-indigo-900/30 mb-4 select-none">
                <span className="text-[9px] font-bold text-indigo-300 uppercase tracking-widest flex items-center gap-1">
                  <Sparkles className="w-3 h-3 text-indigo-400" />
                  Gemini Threat Report
                </span>
                
                <span className="text-[8.5px] font-mono text-slate-500 uppercase">
                  {aiMode === 'ai' ? 'ACTIVE CLOUD INTERCESS' : 'OFFLINE EMBED ADVISOR'}
                </span>
              </div>

              <div id="ai-report-markdown-container" className="space-y-2 text-slate-300 break-words overflow-x-auto text-xs max-h-[300px] overflow-y-auto pr-1">
                {renderMarkdown(aiReport)}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
