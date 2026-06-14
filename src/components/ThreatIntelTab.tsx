import { useState, useMemo, FormEvent } from 'react';
import { Search, Globe, ShieldAlert, Cpu, Trash2, Plus, DownloadCloud, CheckCircle } from 'lucide-react';
import { IOCThreat } from '../types';

interface ThreatIntelProps {
  threats: IOCThreat[];
  onAddThreat: (threat: Partial<IOCThreat>) => void;
  onDeleteThreat: (id: string) => void;
  userRole: string;
}

export default function ThreatIntelTab({
  threats,
  onAddThreat,
  onDeleteThreat,
  userRole
}: ThreatIntelProps) {
  const [searchTerm, setSearchTerm] = useState('');
  const [showAddForm, setShowAddForm] = useState(false);
  const [isUpdatingFeeds, setIsUpdatingFeeds] = useState(false);
  const [updateSuccess, setUpdateSuccess] = useState(false);

  // Form states
  const [indicator, setIndicator] = useState('');
  const [type, setType] = useState<'IP' | 'Domain' | 'Hash'>('IP');
  const [description, setDescription] = useState('');
  const [source, setSource] = useState('AbuseIPDB');

  const isReadOnly = userRole === 'Viewer';

  // Filters application
  const filteredThreats = useMemo(() => {
    return threats.filter(t => {
      if (!searchTerm) return true;
      const term = searchTerm.toLowerCase();
      return (
        t.indicator.toLowerCase().includes(term) ||
        t.type.toLowerCase().includes(term) ||
        t.description.toLowerCase().includes(term) ||
        t.source.toLowerCase().includes(term)
      );
    });
  }, [threats, searchTerm]);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!indicator.trim()) return;

    onAddThreat({
      indicator: indicator.trim(),
      type,
      description: description || 'Local Security Operations Center Manual Intelligence feed entry block.',
      source
    });

    setIndicator('');
    setDescription('');
    setShowAddForm(false);
  };

  const handleFetchGlobalFeeds = () => {
    setIsUpdatingFeeds(true);
    setUpdateSuccess(false);
    
    // Simulate API scraping live Threat Intel hubs
    setTimeout(() => {
      setIsUpdatingFeeds(false);
      setUpdateSuccess(true);
      
      // Inject some new IOCs dynamically to illustrate feeds updating!
      onAddThreat({
        indicator: '54.210.15.55',
        type: 'IP',
        description: 'Compromised cloud VPS host launching brute force waves.',
        source: 'AlienVault OTX'
      });
      onAddThreat({
        indicator: 'auth-phish-bank.ru',
        type: 'Domain',
        description: 'Ransomware credentials delivery/phishing domain.',
        source: 'MalwarePatrol'
      });
      
      setTimeout(() => setUpdateSuccess(false), 4000);
    }, 2000);
  };

  const getSourceStyle = (src: string) => {
    switch (src) {
      case 'AbuseIPDB': return 'text-sky-400 bg-sky-950/20 px-2 py-0.5 rounded border border-sky-900/40 font-mono';
      case 'AlienVault OTX': return 'text-purple-400 bg-purple-950/20 px-2 py-0.5 rounded border border-purple-900/40 font-mono';
      case 'EmergingThreats': return 'text-amber-400 bg-amber-950/20 px-2 py-0.5 rounded border border-amber-900/40 font-mono';
      default: return 'text-slate-400 bg-slate-950 px-2 py-0.5 rounded border border-slate-800 font-mono';
    }
  };

  return (
    <div className="space-y-6">
      {/* Search Header Controls */}
      <div className="bg-slate-900/80 rounded-2xl border border-slate-800 p-4 shadow-xl flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="relative flex-1 max-w-md">
          <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
          <input
            id="threat-search-input"
            type="text"
            placeholder="Search intellectual Indicators of Compromise (IP, payload hash, source)..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full bg-slate-1000/90 bg-slate-950 text-slate-200 pl-10 pr-4 py-2 text-xs rounded-xl border border-slate-800 focus:border-slate-600 focus:outline-none transition font-sans"
          />
        </div>

        <div className="flex items-center gap-2">
          {/* Cron simulated downloader button */}
          <button
            id="sync-feeds-btn"
            disabled={isUpdatingFeeds}
            onClick={handleFetchGlobalFeeds}
            className="flex items-center gap-2 bg-slate-950 hover:bg-slate-900 border border-slate-800 text-slate-300 rounded-lg py-2 px-3 text-xs font-semibold select-none cursor-pointer disabled:opacity-40 transition"
          >
            {isUpdatingFeeds ? (
              <>
                <Cpu className="w-3.5 h-3.5 animate-spin text-teal-400" />
                <span>Syncing Database...</span>
              </>
            ) : updateSuccess ? (
              <>
                <CheckCircle className="w-3.5 h-3.5 text-emerald-400" />
                <span>Dynamic Feeds Synced</span>
              </>
            ) : (
              <>
                <DownloadCloud className="w-3.5 h-3.5 text-teal-500" />
                <span>Pull Cyber Feeds</span>
              </>
            )}
          </button>

          {!isReadOnly && (
            <button
              id="toggle-add-threat-btn"
              onClick={() => setShowAddForm(!showAddForm)}
              className="flex items-center gap-1.5 bg-teal-600 hover:bg-teal-505 bg-indigo-600 hover:bg-indigo-500 text-white rounded-lg py-2 px-3 text-xs font-semibold cursor-pointer border border-indigo-500 transition"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Inoculate IOC</span>
            </button>
          )}
        </div>
      </div>

      {/* Structured manual IOC injection */}
      {showAddForm && (
        <form onSubmit={handleSubmit} className="bg-slate-900/90 rounded-2xl border border-teal-900/30 p-5 shadow-2xl space-y-4 max-w-2xl">
          <div className="border-b border-slate-850 pb-2">
            <h4 className="font-display text-xs font-black tracking-widest text-slate-200 uppercase flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-teal-400" />
              Add Manual Indicator of Compromise (IOC)
            </h4>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="text-[10px] font-mono uppercase text-slate-500 block mb-1">Indicator Variable (IP / Domain / MD5 Hash)</label>
              <input
                id="threat-indicator-input"
                type="text"
                required
                placeholder="e.g. 183.12.115.42 or ransomware-domain.net"
                value={indicator}
                onChange={(e) => setIndicator(e.target.value)}
                className="w-full bg-slate-950 text-slate-200 px-3 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none font-mono"
              />
            </div>

            <div>
              <label className="text-[10px] font-mono uppercase text-slate-500 block mb-1">Indicator Class Shape</label>
              <select
                id="threat-type-select"
                value={type}
                onChange={(e) => setType(e.target.value as 'IP' | 'Domain' | 'Hash')}
                className="w-full bg-slate-950 text-slate-200 px-2 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none"
              >
                <option value="IP">IP Block Address</option>
                <option value="Domain">Domain Query URL</option>
                <option value="Hash">MD5/SHA256 File Hash</option>
              </select>
            </div>

            <div>
              <label className="text-[10px] font-mono uppercase text-slate-500 block mb-1">Intel Source Authority</label>
              <select
                id="threat-source-select"
                value={source}
                onChange={(e) => setSource(e.target.value)}
                className="w-full bg-slate-950 text-slate-200 px-2 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none"
              >
                <option value="AbuseIPDB">AbuseIPDB Block List</option>
                <option value="AlienVault OTX">AlienVault OTX Hive</option>
                <option value="EmergingThreats">EmergingThreats ET Core</option>
                <option value="SANS ISC">SANS DShield Threat Center</option>
                <option value="Manual SOC Admin">Manual SOC Administrator</option>
              </select>
            </div>

            <div>
              <label className="text-[10px] font-mono uppercase text-slate-500 block mb-1">Analysis / Vector Warning Details</label>
              <input
                id="threat-description-input"
                type="text"
                placeholder="e.g. Compromised CobaltStrike backdoor payload host"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                className="w-full bg-slate-950 text-slate-200 px-3 py-1.5 text-xs rounded-lg border border-slate-800 focus:border-indigo-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              id="cancel-add-threat-btn"
              type="button"
              onClick={() => setShowAddForm(false)}
              className="bg-slate-950 hover:bg-slate-900 text-slate-400 rounded-lg py-1.5 px-3.5 text-xs font-semibold border border-slate-800/80 transition cursor-pointer"
            >
              Cancel
            </button>
            <button
              id="submit-add-threat-btn"
              type="submit"
              className="bg-indigo-600 hover:bg-indigo-500 text-white rounded-lg py-1.5 px-4 text-xs font-semibold border border-indigo-500 transition cursor-pointer"
            >
              Add Indicator
            </button>
          </div>
        </form>
      )}

      {/* Threats database listings card */}
      <div className="bg-slate-900/80 rounded-2xl border border-slate-800 overflow-hidden shadow-2xl">
        <table className="w-full border-collapse text-left text-xs text-slate-300">
          <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 text-[10px] uppercase font-mono select-none">
            <tr>
              <th className="py-3 px-4 font-semibold">Flagged Target</th>
              <th className="py-3 px-3 font-semibold">Shape</th>
              <th className="py-3 px-3 font-semibold">Danger Narrative</th>
              <th className="py-3 px-3 font-semibold">Intel Provider Source</th>
              <th className="py-3 px-3 font-semibold">Intelligence Age</th>
              {!isReadOnly && <th className="py-3 px-4 font-semibold text-center">Decline</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60 font-sans">
            {filteredThreats.map((threat) => {
              const badgeTypeColor = 
                threat.type === 'IP' ? 'text-teal-400 bg-teal-950/20 px-2 py-0.5 border border-teal-900/50' :
                threat.type === 'Domain' ? 'text-indigo-400 bg-indigo-950/20 px-2 py-0.5 border border-indigo-900/50' :
                'text-pink-400 bg-pink-950/20 px-2 py-0.5 border border-pink-900/50';

              return (
                <tr key={threat.id} className="hover:bg-slate-850/30 transition">
                  {/* Indicator bad value */}
                  <td className="py-3.5 px-4 font-mono font-medium text-slate-200 text-xs select-all">
                    {threat.indicator}
                  </td>

                  {/* Type badge */}
                  <td className="py-3.5 px-3 select-none">
                    <span className={`text-[9px] font-mono rounded font-extrabold uppercase ${badgeTypeColor}`}>
                      {threat.type}
                    </span>
                  </td>

                  {/* Description */}
                  <td className="py-3.5 px-3 text-slate-400 font-medium max-w-[280px] break-words">
                    {threat.description}
                  </td>

                  {/* Provider feed */}
                  <td className="py-3.5 px-3 select-none">
                    <span className={getSourceStyle(threat.source)}>
                      {threat.source}
                    </span>
                  </td>

                  {/* Updated stamp */}
                  <td className="py-3.5 px-3 text-[10px] text-slate-500 font-mono">
                    {new Date(threat.lastUpdated).toLocaleString([], { hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })}
                  </td>

                  {/* Delete controls */}
                  {!isReadOnly && (
                    <td className="py-3.5 px-4 text-center select-none">
                      <button
                        id={`delete-threat-btn-${threat.id}`}
                        onClick={() => onDeleteThreat(threat.id)}
                        className="text-slate-500 hover:text-red-400 transition p-1 cursor-pointer"
                        title="Delete Intelligence threat indicator record"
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
