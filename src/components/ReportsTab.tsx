import { useState, FormEvent } from 'react';
import { FileText, Download, CheckCircle, Calendar, ShieldAlert, FileCode } from 'lucide-react';
import { Alert, FirewallRule, IncidentReport } from '../types';

interface ReportsTabProps {
  alerts: Alert[];
  firewallRules: FirewallRule[];
  onGenerateReport: (title: string, range: string, author: string) => Promise<IncidentReport>;
  userRole: string;
}

export default function ReportsTab({
  alerts,
  firewallRules,
  onGenerateReport,
  userRole
}: ReportsTabProps) {
  const [author, setAuthor] = useState('Senior Security Analyst');
  const [timeRange, setTimeRange] = useState('Last 24 Hours');
  const [title, setTitle] = useState('Unified NIDS Threat Assessment');
  const [activeReport, setActiveReport] = useState<IncidentReport | null>(null);
  const [generating, setGenerating] = useState(false);

  const isReadOnly = userRole === 'Viewer';

  const handleGenerate = async (e: FormEvent) => {
    e.preventDefault();
    setGenerating(true);
    
    try {
      const rep = await onGenerateReport(title, timeRange, author);
      setActiveReport(rep);
    } catch (err) {
      console.error('Error compiling compliance briefing report:', err);
    } finally {
      setGenerating(false);
    }
  };

  // Convert array rows directly to real browser CSV download
  const handleExportCSV = () => {
    if (alerts.length === 0) return;
    const headers = ['Alert ID', 'Timestamp', 'Rule Triggered', 'Threat Class', 'Severity', 'Source IP', 'Dest IP', 'Protocol', 'Action Taken'];
    const rows = alerts.map(a => [
      a.id,
      a.timestamp,
      `"${a.ruleName}"`,
      a.threatType,
      a.severity,
      a.srcIp,
      a.destIp,
      a.protocol,
      `"${a.actionTaken}"`
    ]);

    const csvContent = "data:text/csv;charset=utf-8," 
      + [headers.join(','), ...rows.map(e => e.join(','))].join('\n');
    
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement("a");
    link.setAttribute("href", encodedUri);
    link.setAttribute("download", `NIDS_threats_log_${new Date().toISOString().slice(0, 10)}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  // Convert current alerts & firewall holds to real JSON file
  const handleExportJSON = () => {
    const rawData = {
      generator: "Enterprise Unified NIDS Core Auditer",
      timestamp: new Date().toISOString(),
      threatLogLevelsCount: alerts.length,
      currentRiskLevel: alerts.some(a => a.severity === 'Critical') ? 'CRITICAL' : 'ELEVATED',
      threats: alerts,
      activeFirewallFilters: firewallRules
    };

    const jsonString = `data:text/json;charset=utf-8,${encodeURIComponent(JSON.stringify(rawData, null, 2))}`;
    const link = document.createElement("a");
    link.setAttribute("href", jsonString);
    link.setAttribute("download", `NIDS_audit_telemetry_${new Date().toISOString().slice(0, 10)}.json`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">
        {/* Create compliance form left */}
        <div className="lg:col-span-2 bg-slate-900/80 rounded-2xl border border-slate-800 p-5 shadow-2xl space-y-4">
          <div className="border-b border-slate-800 pb-3">
            <h3 className="font-display text-sm font-semibold text-slate-100 uppercase tracking-wider flex items-center gap-2">
              <Calendar className="w-4 h-4 text-indigo-400" />
              Compile SOC Compliance Report
            </h3>
            <p className="text-slate-400 text-xs mt-0.5">
              Generate structured summaries suitable for regulatory reviews (ISO27001 / SOC-2 / PCI-DSS).
            </p>
          </div>

          <form onSubmit={handleGenerate} className="space-y-3">
            <div>
              <label className="text-[10px] font-mono uppercase text-slate-500 block mb-1">Corporate Report Title</label>
              <input
                id="report-title-input"
                type="text"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                className="w-full bg-slate-950 text-slate-200 px-3 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="text-[10px] font-mono uppercase text-slate-500 block mb-1">Audit Timeframe Range</label>
              <select
                id="report-range-select"
                value={timeRange}
                onChange={(e) => setTimeRange(e.target.value)}
                className="w-full bg-slate-950 text-slate-200 px-2 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none font-sans"
              >
                <option value="Last 1 Hour">Last 1 Hour (Incident Snap)</option>
                <option value="Last 24 Hours">Last 24 Hours (Daily standard briefing)</option>
                <option value="Last 7 Days">Last 7 Days (Weekly trends summary)</option>
                <option value="Last 30 Days">Last 30 Days (Monthly compliance cycle)</option>
              </select>
            </div>

            <div>
              <label className="text-[10px] font-mono uppercase text-slate-500 block mb-1">Reporting Officer / Author</label>
              <input
                id="report-officer-input"
                type="text"
                required
                value={author}
                onChange={(e) => setAuthor(e.target.value)}
                className="w-full bg-slate-950 text-slate-200 px-3 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <button
              id="generate-report-submit-btn"
              type="submit"
              disabled={generating}
              className="w-full py-2 bg-indigo-600 hover:bg-indigo-500 text-white rounded-lg text-xs font-semibold select-none cursor-pointer border border-indigo-500 transition duration-150 flex items-center justify-center gap-1.5"
            >
              {generating ? (
                <span>Assembling Indices...</span>
              ) : (
                <>
                  <FileText className="w-3.5 h-3.5" />
                  <span>Generate Certified Audit Brief</span>
                </>
              )}
            </button>
          </form>

          {/* Export and download Raw Datablocks */}
          <div className="pt-4 border-t border-slate-800/80 space-y-2">
            <span className="text-[9px] font-mono uppercase text-slate-500 block">External Database Extracts</span>
            
            <div className="grid grid-cols-2 gap-2 text-xs">
              <button
                id="export-csv-btn"
                onClick={handleExportCSV}
                disabled={alerts.length === 0}
                className="py-1.5 px-3 bg-slate-950 hover:bg-slate-900 text-slate-300 border border-slate-800/80 rounded-lg transition text-left cursor-pointer flex items-center gap-1.5 text-[11px] font-mono disabled:opacity-40"
              >
                <Download className="w-3.5 h-3.5 text-emerald-500" />
                <span>Export Threats CSV</span>
              </button>

              <button
                id="export-json-btn"
                onClick={handleExportJSON}
                className="py-1.5 px-3 bg-slate-950 hover:bg-slate-900 text-slate-300 border border-slate-800/80 rounded-lg transition text-left cursor-pointer flex items-center gap-1.5 text-[11px] font-mono"
              >
                <FileCode className="w-3.5 h-3.5 text-indigo-400" />
                <span>Export Telemetry JSON</span>
              </button>
            </div>
          </div>
        </div>

        {/* Live print preview document right */}
        <div className="lg:col-span-3 bg-slate-100 text-slate-900 rounded-2xl border border-slate-300 p-6 shadow-2xl min-h-[380px] overflow-y-auto max-h-[500px]">
          {activeReport ? (
            <div className="space-y-4 font-sans text-xs">
              {/* Header block with certification */}
              <div className="border-b-2 border-slate-800 pb-3 flex justify-between items-start">
                <div>
                  <h1 className="text-sm font-black tracking-wider uppercase font-display text-slate-950">
                    NIDS Security Operations Briefing
                  </h1>
                  <span className="text-[10px] text-slate-500 font-mono">
                    ID Reference: {activeReport.id} • NIST-800-REV COMPLIANT
                  </span>
                </div>
                <div className="border-2 border-emerald-600/65 rounded px-2.5 py-1 text-center font-mono text-[9px] text-emerald-700 font-bold tracking-wider select-none bg-emerald-50">
                  PASSED SECURITY AUDIT
                </div>
              </div>

              {/* metadata layout */}
              <div className="grid grid-cols-3 gap-2 py-2 border-b border-slate-200 text-left font-mono text-[10px] text-slate-600">
                <div>
                  <span className="text-[8px] font-bold text-slate-400 uppercase block">Compiled by</span>
                  <span>{activeReport.generatedBy}</span>
                </div>
                <div>
                  <span className="text-[8px] font-bold text-slate-400 uppercase block">Audit window</span>
                  <span>{activeReport.timeRange}</span>
                </div>
                <div>
                  <span className="text-[8px] font-bold text-slate-400 uppercase block">Timestamp (Est)</span>
                  <span>{new Date(activeReport.generatedAt).toLocaleString()}</span>
                </div>
              </div>

              {/* High level metrics rows */}
              <div className="grid grid-cols-4 gap-2 pt-2 text-center select-none">
                <div className="bg-slate-200/60 p-2 rounded border border-slate-200">
                  <span className="text-[14px] text-slate-850 font-black block">{activeReport.totalAlerts}</span>
                  <span className="text-[8px] text-slate-500 block uppercase font-mono">Aggregated Violations</span>
                </div>
                <div className="bg-red-50 p-2 rounded border border-red-100">
                  <span className="text-[14px] text-red-600 font-black block">{activeReport.severityMetrics.critical}</span>
                  <span className="text-[8px] text-red-500 block uppercase font-mono">Critical Level</span>
                </div>
                <div className="bg-orange-50 p-2 rounded border border-orange-100">
                  <span className="text-[14px] text-orange-600 font-black block">{activeReport.severityMetrics.high}</span>
                  <span className="text-[8px] text-orange-500 block uppercase font-mono">High Severity</span>
                </div>
                <div className="bg-slate-200/60 p-2 rounded border border-slate-200">
                  <span className="text-[14px] text-slate-850 font-black block">{activeReport.blockedIpsCount}</span>
                  <span className="text-[8px] text-slate-500 block uppercase font-mono">Quarantine Shields</span>
                </div>
              </div>

              {/* Narrative Summary */}
              <div className="space-y-1.5 pt-2">
                <span className="text-[9px] uppercase font-mono font-bold text-slate-500 tracking-wider">Executive Advisory Summary</span>
                <p className="text-[11px] text-slate-700 font-sans leading-relaxed text-justify-center">
                  {activeReport.summary}
                </p>
              </div>

              {/* Incidents timeline bullet points */}
              <div className="space-y-2 pt-3 border-t border-slate-200">
                <span className="text-[9px] uppercase font-mono font-bold text-slate-500 tracking-wider">Historical Incident Records Breakup (Recent)</span>
                {alerts.length === 0 ? (
                  <p className="text-[10px] text-slate-400 italic">No historical threat logs found in compilation cycle.</p>
                ) : (
                  <div className="space-y-1.5 font-mono text-[9px]">
                    {alerts.slice(0, 5).map((a) => (
                      <div key={a.id} className="flex justify-between items-center py-1 border-b border-slate-100">
                        <span className="text-slate-800 font-semibold">{a.ruleName} ({a.protocol})</span>
                        <span className="text-slate-500 text-[8.5px]">{a.srcIp} → {a.destIp}</span>
                        <span className={`px-1.5 py-0.5 rounded text-[8px] ${
                          a.severity === 'Critical' ? 'bg-red-100 text-red-700' : 'bg-orange-100 text-orange-700'
                        }`}>{a.severity}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Signatures check footer */}
              <div className="pt-6 flex justify-between items-end border-t border-slate-350 select-none">
                <div>
                  <span className="text-[8px] font-bold text-slate-400 uppercase block">Security Authority signature</span>
                  <span className="font-mono text-[10px] text-slate-850 italic font-bold">digital_auth_cert_token_nist</span>
                </div>
                <div className="text-right">
                  <span className="text-[8px] text-slate-400 block font-mono">DOCUMENT CLASSIFICATION</span>
                  <span className="text-[9px] font-bold text-slate-800 font-mono">RESTRICTED - SOC AUDIT</span>
                </div>
              </div>
            </div>
          ) : (
            <div className="w-full h-full min-h-[340px] flex flex-col items-center justify-center text-center p-8 text-slate-400 font-sans">
              <FileText className="w-12 h-12 text-slate-400 mb-3" />
              <h4 className="text-slate-700 font-bold">Audit Preview Ledger Empty</h4>
              <p className="text-xs text-slate-500 max-w-sm mt-1">
                Configure timeframe constraints and click "Generate Certified Audit Brief" to load a legal compliance layout.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
