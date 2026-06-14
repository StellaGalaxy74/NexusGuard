import { useState, FormEvent } from 'react';
import { ShieldCheck, Plus, Trash2, ToggleLeft, ToggleRight, HelpCircle, Code, ShieldAlert } from 'lucide-react';
import { DetectionRule, Severity, RuleAction, Protocol } from '../types';

interface RulesEditorProps {
  rules: DetectionRule[];
  onCreateRule: (rule: Partial<DetectionRule>) => void;
  onToggleRule: (id: string) => void;
  onDeleteRule: (id: string) => void;
  userRole: string;
}

export default function RulesEditorTab({
  rules,
  onCreateRule,
  onToggleRule,
  onDeleteRule,
  userRole
}: RulesEditorProps) {
  const [showAddForm, setShowAddForm] = useState(false);
  
  // States for new custom rule form
  const [name, setName] = useState('');
  const [protocol, setProtocol] = useState<Protocol | 'ANY'>('TCP');
  const [pattern, setPattern] = useState('');
  const [severity, setSeverity] = useState<Severity>('High');
  const [action, setAction] = useState<RuleAction>('alert');
  const [category, setCategory] = useState('Injection');
  const [useThreshold, setUseThreshold] = useState(false);
  const [threshold, setThreshold] = useState('10');
  const [timeWindow, setTimeWindow] = useState('30');
  
  // Custom Raw Rule Parser (Viper / Snort compiler assistant)
  const [rawSnortRule, setRawSnortRule] = useState('');
  const [parsingError, setParsingError] = useState('');

  const isReadOnly = userRole === 'Viewer';

  const resetForm = () => {
    setName('');
    setProtocol('TCP');
    setPattern('');
    setSeverity('High');
    setAction('alert');
    setCategory('Injection');
    setUseThreshold(false);
    setThreshold('10');
    setTimeWindow('30');
    setRawSnortRule('');
    setParsingError('');
  };

  const handleRuleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;

    onCreateRule({
      name,
      protocol: protocol as Protocol,
      pattern: pattern || undefined,
      severity,
      action,
      category,
      threshold: useThreshold ? Number(threshold) : undefined,
      timeWindow: useThreshold ? Number(timeWindow) : undefined,
    });

    resetForm();
    setShowAddForm(false);
  };

  // Convert custom raw rule (like standard Snort syntax) into active parameters
  const handleCompileSnort = () => {
    try {
      setParsingError('');
      const input = rawSnortRule.trim();
      if (!input) return;

      // Snort rule sample: alert tcp any any -> any 80 (msg:"SQL injection payload"; content:"UNION SELECT"; severity:critical; category:Injection)
      // Standard structure: action proto src_ip src_port -> dest_ip dest_port (msg:"..."; content:"..."; severity:...)
      const ruleRegex = /^(alert|drop|block|log)\s+(tcp|udp|icmp|dns|http|any)\s+[\w/.]+\s+[\w/.]+\s+->\s+[\w/.]+\s+[\w/.]+\s*\((.*)\)$/i;
      const match = input.match(ruleRegex);
      
      if (!match) {
        throw new Error('Invalid Snort format. Structure must look like: alert tcp any any -> any any (msg:"Rule Name"; content:"pattern"; severity:high; category:DoS)');
      }

      const parsedAction = match[1].toLowerCase() as RuleAction;
      const parsedProto = match[2].toUpperCase() as Protocol | 'ANY';
      const body = match[3];

      // Exclude strings in parentheses
      const getParam = (paramName: string) => {
        const regex = new RegExp(`${paramName}:"([^"]+)"|${paramName}:(\\w+)`, 'i');
        const paramMatch = body.match(regex);
        if (paramMatch) {
          return paramMatch[1] || paramMatch[2];
        }
        return '';
      };

      const msg = getParam('msg');
      const content = getParam('content');
      const sev = getParam('severity') || 'Medium';
      const cat = getParam('category') || 'Custom';

      if (!msg) {
        throw new Error('Snort rule parenthesis arguments must contain msg:"Rule Name" parameter.');
      }

      // Populate structured form from compile output
      setName(msg);
      setProtocol(parsedProto);
      setPattern(content);
      setAction(parsedAction);
      
      const capitalizedSev = sev.charAt(0).toUpperCase() + sev.slice(1).toLowerCase() as Severity;
      setSeverity(['Low', 'Medium', 'High', 'Critical'].includes(capitalizedSev) ? capitalizedSev : 'High');
      setCategory(cat);

      setRawSnortRule('');
      // Switch focus to structured rules form
    } catch (e: any) {
      setParsingError(e.message);
    }
  };

  const getSeverityColor = (sev: string) => {
    switch (sev) {
      case 'Critical': return 'text-red-500 bg-red-500/10 border-red-500/25';
      case 'High': return 'text-orange-500 bg-orange-500/10 border-orange-500/25';
      case 'Medium': return 'text-yellow-500 bg-yellow-500/10 border-yellow-500/25';
      default: return 'text-blue-500 bg-blue-500/10 border-blue-500/25';
    }
  };

  return (
    <div className="space-y-6">
      {/* Tab Header Controls */}
      <div className="bg-slate-900/80 rounded-2xl border border-slate-800 p-4 shadow-xl flex items-center justify-between gap-4">
        <div>
          <h3 className="font-display text-sm font-semibold text-slate-100 uppercase tracking-wider">
            Intrusion Signature Database
          </h3>
          <p className="text-slate-400 text-xs mt-0.5">
            Manage Snort-equivalent detection signatures. Rules are hot-loaded in back-end state threads dynamically.
          </p>
        </div>

        {!isReadOnly && (
          <button
            id="toggle-add-rule-btn"
            onClick={() => {
              setShowAddForm(!showAddForm);
              setParsingError('');
            }}
            className="flex items-center gap-1.5 bg-indigo-600 hover:bg-indigo-500 text-white rounded-lg py-2 px-3.5 text-xs font-semibold cursor-pointer border border-indigo-500 transition"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Add Rule</span>
          </button>
        )}
      </div>

      {/* Add Rule Form & Compiler */}
      {showAddForm && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 bg-slate-900/90 rounded-2xl border border-indigo-900/30 p-5 shadow-2xl">
          {/* Section 1: Raw Snort Compiler Assistant */}
          <div className="space-y-4">
            <div className="border-b border-slate-800 pb-3">
              <h4 className="font-display text-xs font-bold text-slate-200 tracking-widest uppercase flex items-center gap-1.5">
                <Code className="w-4 h-4 text-indigo-400" />
                Raw Snort Rule Parser
              </h4>
              <span className="text-[10px] text-slate-400">Compile rules immediately by writing standard Snort/Suricata statements.</span>
            </div>

            <div className="space-y-3">
              <textarea
                id="raw-snort-textarea"
                rows={3}
                placeholder='alert tcp any any -> any any (msg:"Malicious API Query"; content:"/admin/secrets"; severity:critical; category:Malware)'
                value={rawSnortRule}
                onChange={(e) => setRawSnortRule(e.target.value)}
                className="w-full bg-slate-950 text-slate-300 font-mono text-xs p-3.5 rounded-xl border border-slate-800 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500/20"
              />
              
              {parsingError && (
                <div id="parse-error-box" className="p-2.5 bg-red-950/20 border border-red-900/30 rounded-lg text-[10px] font-mono text-red-400">
                  {parsingError}
                </div>
              )}

              <button
                id="parse-snort-btn"
                type="button"
                onClick={handleCompileSnort}
                className="bg-indigo-950 hover:bg-indigo-900 text-indigo-300 rounded-lg py-1.5 px-3.5 text-xs font-semibold transition border border-indigo-900/55 cursor-pointer flex items-center gap-1.5"
              >
                <span>Compile Statement</span>
              </button>
            </div>
          </div>

          {/* Section 2: Structured Parameter Form */}
          <form onSubmit={handleRuleSubmit} className="space-y-4 border-t lg:border-t-0 lg:border-l border-slate-800 lg:pl-6 pt-5 lg:pt-0">
            <div className="border-b border-slate-800 pb-3">
              <h4 className="font-display text-xs font-bold text-slate-200 tracking-widest uppercase flex items-center gap-1.5">
                Structured Parameters Settings
              </h4>
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div className="col-span-2">
                <label className="text-[10px] font-mono uppercase text-slate-500 block mb-1">Rule Name / Descriptor</label>
                <input
                  id="rule-name-input"
                  type="text"
                  required
                  placeholder="e.g. SQL Injections Union Select Probe"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="w-full bg-slate-950 text-slate-200 px-3 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="text-[10px] font-mono uppercase text-slate-500 block mb-1">Layer Protocol</label>
                <select
                  id="rule-protocol-select"
                  value={protocol}
                  onChange={(e) => setProtocol(e.target.value as Protocol | 'ANY')}
                  className="w-full bg-slate-950 text-slate-200 px-2 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none"
                >
                  <option value="TCP">TCP</option>
                  <option value="UDP">UDP</option>
                  <option value="ICMP">ICMP</option>
                  <option value="DNS">DNS</option>
                  <option value="HTTP">HTTP</option>
                  <option value="ANY">ANY (All Frames)</option>
                </select>
              </div>

              <div>
                <label className="text-[10px] font-mono uppercase text-slate-500 block mb-1">Severity Rating</label>
                <select
                  id="rule-severity-select"
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value as Severity)}
                  className="w-full bg-slate-950 text-slate-200 px-2 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none"
                >
                  <option value="Low">Low (Audit log)</option>
                  <option value="Medium">Medium (Attention)</option>
                  <option value="High">High (Urgent Escalation)</option>
                  <option value="Critical">Critical (Immediate Block)</option>
                </select>
              </div>

              <div>
                <label className="text-[10px] font-mono uppercase text-slate-500 block mb-1">Response Action</label>
                <select
                  id="rule-action-select"
                  value={action}
                  onChange={(e) => setAction(e.target.value as RuleAction)}
                  className="w-full bg-slate-950 text-slate-200 px-2 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none"
                >
                  <option value="alert">Alert (Audit record only)</option>
                  <option value="block">Block (Firewall isolation)</option>
                  <option value="drop">Drop (Silent Connection drop)</option>
                  <option value="log">Log Only</option>
                </select>
              </div>

              <div>
                <label className="text-[10px] font-mono uppercase text-slate-500 block mb-1">Threat Class</label>
                <select
                  id="rule-category-select"
                  value={category}
                  onChange={(e) => setCategory(e.target.value)}
                  className="w-full bg-slate-950 text-slate-200 px-2 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none"
                >
                  <option value="Injection">Database Injection</option>
                  <option value="DoS">Denial of Service (DoS)</option>
                  <option value="Scans">Network Scans</option>
                  <option value="BruteForce">Brute-Force Attack</option>
                  <option value="Malware">Malware Activity</option>
                  <option value="Custom">Custom Audit</option>
                </select>
              </div>

              <div className="col-span-2">
                <label className="text-[10px] font-mono uppercase text-slate-500 block mb-1">Hex or ASCII regex payload match pattern</label>
                <input
                  id="rule-pattern-input"
                  type="text"
                  placeholder="e.g. UNION\s+SELECT or <script>"
                  value={pattern}
                  onChange={(e) => setPattern(e.target.value)}
                  className="w-full bg-slate-950 text-slate-200 px-3 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none font-mono"
                />
              </div>

              <div className="col-span-2 flex items-center gap-2 mt-1">
                <input
                  type="checkbox"
                  id="threshold-cb"
                  checked={useThreshold}
                  onChange={(e) => setUseThreshold(e.target.checked)}
                  className="rounded border-slate-800 bg-slate-950 text-indigo-600 focus:ring-indigo-500/20"
                />
                <label htmlFor="threshold-cb" className="text-xs text-slate-400 font-mono select-none cursor-pointer">
                  Require aggregation threshold (Flood limit)
                </label>
              </div>

              {useThreshold && (
                <>
                  <div>
                    <label className="text-[10px] font-mono uppercase text-slate-500 block mb-1">Burst Threshold count</label>
                    <input
                      id="rule-threshold-count-input"
                      type="number"
                      value={threshold}
                      onChange={(e) => setThreshold(e.target.value)}
                      className="w-full bg-slate-950 text-slate-200 px-3 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="text-[10px] font-mono uppercase text-slate-500 block mb-1">Time Window (seconds)</label>
                    <input
                      id="rule-timewindow-input"
                      type="number"
                      value={timeWindow}
                      onChange={(e) => setTimeWindow(e.target.value)}
                      className="w-full bg-slate-950 text-slate-200 px-3 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none"
                    />
                  </div>
                </>
              )}
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                id="cancel-add-rule-btn"
                type="button"
                onClick={resetForm}
                className="bg-slate-950 hover:bg-slate-900 text-slate-400 rounded-lg py-1.5 px-3.5 text-xs font-semibold border border-slate-800/80 transition cursor-pointer"
              >
                Clear Form
              </button>
              <button
                id="submit-add-rule-btn"
                type="submit"
                className="bg-indigo-600 hover:bg-indigo-500 text-white rounded-lg py-1.5 px-4 text-xs font-semibold border border-indigo-500 shadow-xl transition cursor-pointer font-sans"
              >
                Register Rule
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Rules ledger table */}
      <div className="bg-slate-900/80 rounded-2xl border border-slate-800 overflow-hidden shadow-2xl">
        <table className="w-full border-collapse text-left text-xs text-slate-300">
          <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 text-[10px] uppercase font-mono select-none">
            <tr>
              <th className="py-3 px-4 font-semibold">Active</th>
              <th className="py-3 px-3 font-semibold">Rule Name</th>
              <th className="py-3 px-3 font-semibold">Proto</th>
              <th className="py-3 px-3 font-semibold">Pattern Match</th>
              <th className="py-3 px-3 font-semibold">Severity</th>
              <th className="py-3 px-3 font-semibold">Action Mode</th>
              <th className="py-3 px-3 font-semibold">Class</th>
              {!isReadOnly && <th className="py-3 px-4 font-semibold text-center">Actions</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60 font-sans">
            {rules.map((rule) => {
              const ruleBadgeStyle = getSeverityColor(rule.severity);
              const actionBadgeStyle = 
                rule.action === 'block' ? 'text-red-400 bg-red-950/25 border border-red-900/50' :
                rule.action === 'drop' ? 'text-amber-400 bg-amber-950/25 border border-amber-900/50' :
                'text-teal-400 bg-teal-950/25 border border-teal-900/50';

              return (
                <tr key={rule.id} className={`hover:bg-slate-850/30 transition ${!rule.enabled ? 'opacity-45' : ''}`}>
                  {/* Status Toggle Switch */}
                  <td className="py-3 px-4">
                    <button
                      id={`toggle-rule-state-btn-${rule.id}`}
                      disabled={isReadOnly}
                      onClick={() => onToggleRule(rule.id)}
                      className="text-slate-400 disabled:opacity-40 disabled:cursor-not-allowed hover:text-white transition cursor-pointer"
                    >
                      {rule.enabled ? (
                        <ToggleRight className="w-5 h-5 text-indigo-500" />
                      ) : (
                        <ToggleLeft className="w-5 h-5 text-slate-600" />
                      )}
                    </button>
                  </td>

                  {/* Name detail */}
                  <td className="py-3 px-3">
                    <div className="flex flex-col gap-0.5">
                      <span className="font-semibold text-slate-200 text-xs">{rule.name}</span>
                      {rule.threshold && (
                        <span className="text-[9px] text-indigo-400 font-mono">
                          Limit: {rule.threshold} hits / {rule.timeWindow}s
                        </span>
                      )}
                    </div>
                  </td>

                  {/* Protocol */}
                  <td className="py-3 px-3 font-mono text-[11px] font-bold text-slate-400">
                    {rule.protocol}
                  </td>

                  {/* Pattern */}
                  <td className="py-3 px-3 max-w-[180px] truncate" title={rule.pattern || 'Traffic statistics'}>
                    {rule.pattern ? (
                      <span className="font-mono text-[10px] text-teal-300-90 select-all bg-slate-950 px-1.5 py-0.5 rounded border border-slate-850/50">
                        {rule.pattern}
                      </span>
                    ) : (
                      <span className="text-[10px] text-slate-500 italic">Dynamic Threshold</span>
                    )}
                  </td>

                  {/* Severity */}
                  <td className="py-3 px-3 select-none">
                    <span className={`text-[9px] px-2 py-0.5 rounded-full border font-bold ${ruleBadgeStyle}`}>
                      {rule.severity}
                    </span>
                  </td>

                  {/* Action Mode */}
                  <td className="py-3 px-3 select-none">
                    <span className={`text-[9px] font-mono px-2 py-0.5 rounded font-bold uppercase ${actionBadgeStyle}`}>
                      {rule.action}
                    </span>
                  </td>

                  {/* Category Class */}
                  <td className="py-3 px-3 text-[11px] text-slate-400 font-medium">
                    {rule.category}
                  </td>

                  {/* Delete controls */}
                  {!isReadOnly && (
                    <td className="py-3 px-4 text-center select-none">
                      <button
                        id={`delete-rule-btn-${rule.id}`}
                        onClick={() => onDeleteRule(rule.id)}
                        className="text-slate-500 hover:text-red-400 transition p-1 cursor-pointer"
                        title="Remove custom rule signature"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
