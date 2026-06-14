import { useEffect, useState } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import { Shield, Sparkles, MapPin, AlertCircle } from 'lucide-react';
import { Alert } from '../types';

interface MapNode {
  id: string;
  name: string;
  x: number;
  y: number;
  type: 'attacker' | 'victim' | 'routing';
  country: string;
  ip: string;
}

const GLOBAL_NODES: MapNode[] = [
  { id: 'us-east', name: 'DDoS Botnet Hub', x: 200, y: 150, type: 'attacker', country: 'United States', ip: '209.11.42.18' },
  { id: 'nl-host', name: 'SQLi Scanner Host', x: 500, y: 110, type: 'attacker', country: 'Germany / Netherlands', ip: '85.25.120.21' },
  { id: 'ru-proxy', name: 'Tor Outbound Node', x: 580, y: 100, type: 'attacker', country: 'Russia / TOR Proxy', ip: '185.220.101.4' },
  { id: 'internal-db', name: 'Corp Database Host', x: 420, y: 280, type: 'victim', country: 'Internal Server Subnet', ip: '192.168.10.45' },
  { id: 'internal-web', name: 'Web Server Gateway', x: 440, y: 220, type: 'victim', country: 'Internal DMZ Root', ip: '192.168.10.15' },
  { id: 'dns-sec', name: 'Corporate DNS Server', x: 380, y: 200, type: 'victim', country: 'Internal Core Host', ip: '192.168.10.104' },
];

interface GeographicMapProps {
  recentAlerts: Alert[];
}

export default function RadarThreatMap({ recentAlerts }: GeographicMapProps) {
  const [pulses, setPulses] = useState<{ id: string; fromX: number; fromY: number; toX: number; toY: number; severity: string }[]>([]);
  const [radarAngle, setRadarAngle] = useState(0);

  // Rotate custom tactical radar sweep
  useEffect(() => {
    let animationFrameId: number;
    const rotate = () => {
      setRadarAngle((prev) => (prev + 0.8) % 360);
      animationFrameId = requestAnimationFrame(rotate);
    };
    animationFrameId = requestAnimationFrame(rotate);
    return () => cancelAnimationFrame(animationFrameId);
  }, []);

  // Whenever a new alert is received, trigger a visual beam injection
  useEffect(() => {
    if (recentAlerts.length === 0) return;
    const latest = recentAlerts[0];
    
    // Attempt to map IP to our nodes
    let sourceNode = GLOBAL_NODES.find(n => n.ip === latest.srcIp);
    let targetNode = GLOBAL_NODES.find(n => n.ip === latest.destIp);

    // Fallback if IPs are random simulated ones
    if (!sourceNode) {
      // Pick a random external block node
      const attackers = GLOBAL_NODES.filter(n => n.type === 'attacker');
      sourceNode = attackers[Math.floor(Math.random() * attackers.length)];
    }
    if (!targetNode) {
      // Pick a random internal target node
      const victims = GLOBAL_NODES.filter(n => n.type === 'victim');
      targetNode = victims[Math.floor(Math.random() * victims.length)];
    }

    const newPulse = {
      id: Math.random().toString(36).substring(2, 9),
      fromX: sourceNode.x,
      fromY: sourceNode.y,
      toX: targetNode.x,
      toY: targetNode.y,
      severity: latest.severity
    };

    setPulses((prev) => [...prev, newPulse].slice(-15)); // Limit maximum on-screen concurrent pulses

    // Cleanup pulse after animation completes
    const timer = setTimeout(() => {
      setPulses((prev) => prev.filter(p => p.id !== newPulse.id));
    }, 2000);

    return () => clearTimeout(timer);
  }, [recentAlerts]);

  const getSeverityBg = (sev: string) => {
    switch (sev) {
      case 'Critical': return 'fill-red-500 stroke-red-500';
      case 'High': return 'fill-orange-500 stroke-orange-500';
      case 'Medium': return 'fill-yellow-500 stroke-yellow-500';
      default: return 'fill-blue-500 stroke-blue-500';
    }
  };

  return (
    <div className="relative w-full h-[320px] bg-slate-950/90 rounded-2xl border border-slate-800/80 p-4 overflow-hidden shadow-2xl flex flex-col justify-between">
      {/* Background World Grid Overlay */}
      <div className="absolute inset-0 pointer-events-none opacity-[0.06] bg-[linear-gradient(rgba(18,113,255,0.15)_1px,transparent_1px),linear-gradient(90deg,rgba(18,113,255,0.15)_1px,transparent_1px)] bg-[size:24px_24px]" />

      {/* Radar Radial Center Glow */}
      <div className="absolute top-[180px] left-[410px] -translate-x-1/2 -translate-y-1/2 w-[340px] h-[340px] rounded-full border border-emerald-500/10 pointer-events-none flex items-center justify-center">
        <div className="w-[240px] h-[240px] rounded-full border border-emerald-500/5" />
        <div className="absolute w-[120px] h-[120px] rounded-full border border-emerald-500/10" />
        
        {/* Animated Sweep Sweep */}
        <div 
          className="absolute w-full h-full rounded-full pointer-events-none"
          style={{
            transform: `rotate(${radarAngle}deg)`,
            background: 'conic-gradient(from 0deg, rgba(16, 185, 129, 0.15) 0deg, rgba(16, 185, 129, 0) 60deg)',
          }}
        />
      </div>

      {/* Header and Controls */}
      <div className="z-10 flex items-center justify-between pointer-events-none">
        <div className="flex items-center gap-2">
          <div className="w-2.5 h-2.5 rounded-full bg-emerald-500 animate-ping" />
          <h3 className="font-display text-sm font-semibold tracking-wider text-slate-100 uppercase">
            Active Threat Geography Grid
          </h3>
        </div>
        <div className="flex items-center gap-1.5 bg-slate-900/90 border border-slate-800 px-2.5 py-1 rounded-full text-[11px] text-slate-400 font-mono shadow-inner">
          <Shield className="w-3.5 h-3.5 text-emerald-500" />
          <span>SOC FEED: 6 NODES ONLINE</span>
        </div>
      </div>

      <div className="relative flex-1 w-full min-h-[220px]">
        {/* Interactive Threat Map Nodes Layer */}
        <svg className="absolute inset-0 w-full h-full" viewBox="0 0 800 320" preserveAspectRatio="none">
          {/* Static geographical fake routes / connections just for HUD depth */}
          <line x1="200" y1="150" x2="380" y2="200" stroke="rgba(71, 85, 105, 0.2)" strokeWidth="1" strokeDasharray="3 3" />
          <line x1="500" y1="110" x2="440" y2="220" stroke="rgba(71, 85, 105, 0.2)" strokeWidth="1" strokeDasharray="3 3" />
          <line x1="580" y1="100" x2="420" y2="280" stroke="rgba(71, 85, 105, 0.2)" strokeWidth="1" strokeDasharray="3 3" />

          {/* Active attack pulse beams */}
          {pulses.map((p) => (
            <g key={p.id}>
              {/* Core animated attack vector beam line */}
              <motion.line
                x1={p.fromX}
                y1={p.fromY}
                x2={p.toX}
                y2={p.toY}
                className={p.severity === 'Critical' ? 'stroke-red-500' : p.severity === 'High' ? 'stroke-orange-500' : 'stroke-yellow-500'}
                strokeWidth="2.5"
                initial={{ strokeDasharray: '0 100', opacity: 0.8 }}
                animate={{ strokeDasharray: '100 0', opacity: [0.8, 1, 0.2] }}
                transition={{ duration: 1.2, ease: 'easeOut' }}
              />

              {/* Laser dot traveling from source to destination */}
              <motion.circle
                r="4.5"
                className={p.severity === 'Critical' ? 'fill-red-400' : p.severity === 'High' ? 'fill-orange-400' : 'fill-yellow-400'}
                initial={{ cx: p.fromX, cy: p.fromY, opacity: 1 }}
                animate={{ cx: p.toX, cy: p.toY, opacity: [1, 1, 0], scale: [1, 1.3, 1] }}
                transition={{ duration: 1.2, ease: 'easeIn' }}
              />
            </g>
          ))}

          {/* Render All Network Nodes on coordinate space */}
          {GLOBAL_NODES.map((node) => {
            const isAttacker = node.type === 'attacker';
            const nodeColor = isAttacker ? 'fill-rose-500 stroke-rose-600' : 'fill-emerald-500 stroke-emerald-600';
            
            return (
              <g key={node.id} className="cursor-help group">
                {/* Dynamic concentric ping pulse rings around attacker nodes when threats map is scanning */}
                {isAttacker && (
                  <circle
                    cx={node.x}
                    cy={node.y}
                    r="14"
                    fill="none"
                    className="stroke-rose-500/25"
                    strokeWidth="1"
                    style={{
                      transformOrigin: `${node.x}px ${node.y}px`,
                      animation: 'pulse-ring 3s infinite'
                    }}
                  />
                )}

                {!isAttacker && (
                  <circle
                    cx={node.x}
                    cy={node.y}
                    r="12"
                    fill="none"
                    className="stroke-emerald-500/25"
                    strokeWidth="1"
                    style={{
                      transformOrigin: `${node.x}px ${node.y}px`,
                      animation: 'pulse-ring 4s infinite'
                    }}
                  />
                )}

                {/* Node center point */}
                <circle
                  cx={node.x}
                  cy={node.y}
                  r={isAttacker ? 5.5 : 5}
                  className={`transition-all duration-300 group-hover:scale-150 ${nodeColor}`}
                  strokeWidth="1.5"
                />

                {/* Anchor text labels nicely offset */}
                <text
                  x={node.x}
                  y={node.y - 10}
                  textAnchor="middle"
                  className="fill-slate-300 font-sans font-medium text-[10px] tracking-wide pointer-events-none drop-shadow-[0_1px_2px_rgba(0,0,0,0.9)]"
                >
                  {node.name}
                </text>
                <text
                  x={node.x}
                  y={node.y + 18}
                  textAnchor="middle"
                  className="fill-slate-500 font-mono text-[8px] pointer-events-none"
                >
                  {node.ip}
                </text>
              </g>
            );
          })}
        </svg>

        {/* Legend */}
        <div className="absolute bottom-1 left-2 flex items-center gap-3 bg-slate-900/85 backdrop-blur px-3 py-1.5 rounded-lg border border-slate-800 text-[10px] font-mono select-none">
          <div className="flex items-center gap-1">
            <span className="w-2 h-2 rounded-full bg-rose-500" />
            <span className="text-slate-400">Threat Source</span>
          </div>
          <div className="flex items-center gap-1">
            <span className="w-2 h-2 rounded-full bg-emerald-500" />
            <span className="text-slate-400">LAN Host Node</span>
          </div>
        </div>
      </div>
    </div>
  );
}
