import { useState, useMemo, useEffect } from 'react';
import { Search, Filter, Cpu, Play, Square, Code, Terminal, Eye } from 'lucide-react';
import { Packet } from '../types';

interface PacketSnifferProps {
  packets: Packet[];
  onTriggerSimulate: (type: string) => void;
  isCapturing: boolean;
  onControlCapture: (action: string) => void;
}

export default function PacketSnifferTab({
  packets,
  onTriggerSimulate,
  isCapturing,
  onControlCapture
}: PacketSnifferProps) {
  const [selectedPacket, setSelectedPacket] = useState<Packet | null>(null);
  const [protoFilter, setProtoFilter] = useState<string>('ALL');
  const [searchTerm, setSearchTerm] = useState('');
  const [anomalyOnly, setAnomalyOnly] = useState(false);

  // Set default selected packet on boot
  useEffect(() => {
    if (packets.length > 0 && !selectedPacket) {
      setSelectedPacket(packets[0]);
    }
  }, [packets, selectedPacket]);

  // Filters application
  const filteredPackets = useMemo(() => {
    return packets.filter(p => {
      if (protoFilter !== 'ALL' && p.protocol !== protoFilter) return false;
      if (anomalyOnly && !p.flagged) return false;
      if (searchTerm) {
        const lower = searchTerm.toLowerCase();
        return (
          p.srcIp.toLowerCase().includes(lower) ||
          p.destIp.toLowerCase().includes(lower) ||
          p.payload.toLowerCase().includes(lower) ||
          p.id.toLowerCase().includes(lower) ||
          String(p.destPort).includes(lower)
        );
      }
      return true;
    });
  }, [packets, protoFilter, searchTerm, anomalyOnly]);

  // Convert raw payload string into beautiful formatted Hex dump + ASCII represent block
  const hexDump = (text: string) => {
    const bytes: string[] = [];
    for (let i = 0; i < text.length; i++) {
      bytes.push(text.charCodeAt(i).toString(16).padStart(2, '0').toUpperCase());
    }
    
    const lines = [];
    for (let i = 0; i < bytes.length; i += 16) {
      const chunk = bytes.slice(i, i + 16);
      const hexPart = chunk.join(' ');
      const asciiPart = text.slice(i, i + 16).replace(/[^\x20-\x7E]/g, '.');
      const offset = i.toString(16).padStart(4, '0').toUpperCase();
      lines.push(`${offset}   ${hexPart.padEnd(48, ' ')}   ${asciiPart}`);
    }
    return lines.join('\n');
  };

  return (
    <div className="space-y-6">
      {/* Search Filter Head Controls */}
      <div className="bg-slate-900/80 rounded-2xl border border-slate-800 p-4 shadow-xl flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="flex items-center gap-3 flex-1">
          {/* Query Search */}
          <div className="relative flex-1 max-w-md">
            <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
            <input
              id="packet-search-input"
              type="text"
              placeholder="Search source IP, payload buffers, or ports..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="w-full bg-slate-950/90 text-slate-200 pl-10 pr-4 py-2 text-xs rounded-xl border border-slate-800 focus:border-slate-600 focus:outline-none transition font-sans"
            />
          </div>

          {/* Quick Filter Selectors */}
          <div className="flex items-center gap-1.5 bg-slate-950 p-1.5 rounded-xl border border-slate-800">
            <Filter className="w-3.5 h-3.5 text-slate-500 mx-1.5" />
            {['ALL', 'TCP', 'UDP', 'ICMP', 'DNS', 'HTTP'].map((proto) => (
              <button
                key={proto}
                onClick={() => setProtoFilter(proto)}
                className={`py-1 px-3 text-[10px] font-mono rounded-lg font-medium transition cursor-pointer ${
                  protoFilter === proto ? 'bg-slate-850 text-slate-100 border border-slate-700/80' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {proto}
              </button>
            ))}
          </div>
        </div>

        {/* Toggle anomalous view of traffic packet history block */}
        <div className="flex items-center gap-4">
          <label className="flex items-center gap-2 text-xs text-slate-400 font-mono select-none cursor-pointer">
            <input
              id="hide-benign-checkbox"
              type="checkbox"
              checked={anomalyOnly}
              onChange={(e) => setAnomalyOnly(e.target.checked)}
              className="rounded border-slate-800 bg-slate-950 text-rose-500 focus:ring-rose-500/20"
            />
            <span>Anomalous Only</span>
          </label>

          <span className="text-[11px] font-mono text-slate-500 bg-slate-950 px-3 py-1.5 rounded-lg border border-slate-800">
            {filteredPackets.length} PACKETS CAPTURED
          </span>
        </div>
      </div>

      {/* Primary Split: Ledger List and Hex Analyzer */}
      <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">
        {/* Packets Ledger List */}
        <div className="lg:col-span-3 bg-slate-900/80 rounded-2xl border border-slate-800 overflow-hidden flex flex-col h-[480px]">
          <div className="bg-slate-950/60 px-4 py-3 border-b border-slate-800 flex items-center justify-between select-none">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-emerald-500" />
              <h3 className="font-display text-xs font-bold text-slate-300 uppercase tracking-widest">
                Raw Packet Frame Capture
              </h3>
            </div>
            {isCapturing ? (
              <span className="flex items-center gap-1.5 text-[9px] font-mono font-bold text-emerald-400">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-ping" />
                STREAMING LIVE
              </span>
            ) : (
              <span className="text-[9px] font-mono font-bold text-slate-500">
                MONITOR INACTIVE
              </span>
            )}
          </div>

          <div className="flex-1 overflow-y-auto">
            {filteredPackets.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center p-8 text-center text-slate-500">
                <Eye className="w-8 h-8 text-slate-700 animate-pulse mb-2.5" />
                <span className="text-xs">No matching frame packets found in sniffer.</span>
                <span className="text-[10px] mt-1 text-slate-600">Ensure active traffic filters or dispatch an attack payload.</span>
              </div>
            ) : (
              <table className="w-full border-collapse text-left font-mono text-xs text-slate-300">
                <thead className="bg-slate-950 text-slate-400 sticky top-0 border-b border-slate-800 text-[10px] uppercase select-none">
                  <tr>
                    <th className="py-2.5 px-4 font-semibold">Time</th>
                    <th className="py-2.5 px-3 font-semibold">Source IP</th>
                    <th className="py-2.5 px-3 font-semibold">Dir</th>
                    <th className="py-2.5 px-3 font-semibold">Target IP</th>
                    <th className="py-2.5 px-2 font-semibold">Proto</th>
                    <th className="py-2.5 px-2 font-semibold text-right">Size</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {filteredPackets.map((p) => {
                    const isSelected = selectedPacket?.id === p.id;
                    const protocolBadge = 
                      p.protocol === 'TCP' ? 'text-teal-400' :
                      p.protocol === 'UDP' ? 'text-blue-400' :
                      p.protocol === 'ICMP' ? 'text-amber-400' :
                      p.protocol === 'DNS' ? 'text-fuchsia-400' :
                      'text-violet-400';

                    return (
                      <tr
                        key={p.id}
                        onClick={() => setSelectedPacket(p)}
                        className={`hover:bg-slate-850/50 cursor-pointer transition border-l-2 ${
                          isSelected ? 'bg-slate-850 border-l-emerald-500 text-slate-100' : p.flagged ? 'border-l-rose-500/80 bg-rose-950/10' : 'border-l-transparent'
                        }`}
                      >
                        <td className="py-2 px-4 text-[11px] text-slate-400 whitespace-nowrap">
                          {new Date(p.timestamp).toLocaleTimeString([], { hour12: false })}
                        </td>
                        <td className="py-2 px-3 text-[11px] font-medium truncate max-w-[110px]" title={p.srcIp}>
                          {p.srcIp}
                        </td>
                        <td className="py-2 px-3 text-slate-500 text-[10px]">→</td>
                        <td className="py-2 px-3 text-[11px] font-medium truncate max-w-[110px]" title={p.destIp}>
                          {p.destIp}
                          <span className="text-slate-500 font-sans text-[10px] ml-1">:{p.destPort}</span>
                        </td>
                        <td className={`py-2 px-2 text-[11px] font-bold ${protocolBadge}`}>
                          {p.protocol}
                        </td>
                        <td className="py-2 px-3 text-right text-slate-400 text-[11px]">
                          {p.size} B
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </div>

        {/* Selected Packet Frame Hex Analyzer */}
        <div className="lg:col-span-2 bg-slate-900/80 rounded-2xl border border-slate-800 flex flex-col h-[480px]">
          <div className="bg-slate-950/60 px-4 py-3 border-b border-slate-800 flex items-center justify-between select-none shrink-0">
            <div className="flex items-center gap-2">
              <Code className="w-4 h-4 text-teal-400" />
              <h3 className="font-display text-xs font-bold text-slate-300 uppercase tracking-widest">
                Cyber Inspector Pcap Hex
              </h3>
            </div>
            {selectedPacket && (
              <span className="text-[10px] font-mono text-slate-400 bg-slate-950 px-2 py-0.5 rounded border border-slate-800">
                FRAME ID: {selectedPacket.id.substr(4, 5).toUpperCase()}
              </span>
            )}
          </div>

          <div className="flex-1 overflow-y-auto p-4 space-y-4">
            {selectedPacket ? (
              <div className="space-y-4 font-mono text-xs">
                {/* Structural metrics panel */}
                <div className="grid grid-cols-2 gap-2 bg-slate-950/60 p-3 rounded-xl border border-slate-800/80 text-[11px]">
                  <div>
                    <span className="text-slate-500 uppercase text-[9px] block">Frame Size</span>
                    <span className="text-slate-300 font-medium">{selectedPacket.size} Bytes ({selectedPacket.size * 8} bits)</span>
                  </div>
                  <div>
                    <span className="text-slate-500 uppercase text-[9px] block">Network Layer Protocol</span>
                    <span className="text-teal-400 font-bold">{selectedPacket.protocol} (RFC-SPEC)</span>
                  </div>
                  <div className="mt-2.5">
                    <span className="text-slate-500 uppercase text-[9px] block">Source Ingress</span>
                    <span className="text-slate-300">{selectedPacket.srcIp}:{selectedPacket.srcPort}</span>
                  </div>
                  <div className="mt-2.5">
                    <span className="text-slate-500 uppercase text-[9px] block">Target Egress</span>
                    <span className="text-slate-300">{selectedPacket.destIp}:{selectedPacket.destPort}</span>
                  </div>
                </div>

                {/* Plain text ASCII inspector */}
                <div className="space-y-1.5">
                  <span className="text-[10px] uppercase text-slate-500 font-semibold tracking-wide select-none">ASCII Transmitted Header Raw</span>
                  <div className="w-full bg-slate-950 p-3 rounded-xl border border-slate-800/80 text-teal-300/90 text-[11px] overflow-x-auto whitespace-pre-wrap leading-relaxed max-h-[140px] overflow-y-auto font-mono">
                    {selectedPacket.payload || '[Empty Encapsulated Handshake Payload Packet]'}
                  </div>
                </div>

                {/* Hexademical representation layout */}
                <div className="space-y-1.5">
                  <span className="text-[10px] uppercase text-slate-500 font-semibold tracking-wide select-none">Binary Hexdump Stream</span>
                  <pre className="w-full bg-slate-950 p-3 rounded-xl border border-slate-800/80 text-[10px] text-slate-400 overflow-x-auto select-all leading-normal max-h-[170px] overflow-y-auto font-mono scrollbar-thin">
                    {hexDump(selectedPacket.payload || 'HANDSHAKE')}
                  </pre>
                </div>
              </div>
            ) : (
              <div className="w-full h-full flex flex-col items-center justify-center text-center text-slate-500 font-mono">
                <Cpu className="w-10 h-10 text-slate-700 animate-spin mb-2.5" />
                <span className="text-xs">No Frame Inspected.</span>
                <span className="text-[10px] text-slate-600 mt-1">Select any captured stream packet from the left.</span>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
