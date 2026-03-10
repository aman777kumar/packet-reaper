import { useState, useEffect, useRef, useCallback } from "react";

const THREAT_TYPES = ["PORT_SCAN", "ARP_SPOOF", "ICMP_FLOOD", "DNS_ANOMALY", "BEACON", "VOL_SPIKE", "NULL_SCAN", "XMAS_SCAN"];
const PROTOCOLS = ["TCP", "UDP", "ICMP", "ARP", "DNS", "HTTP", "HTTPS", "UNKNOWN"];
const VENDORS = ["Intel Corp", "Cisco Systems", "Apple Inc", "Samsung", "Raspberry Pi", "ASUSTek", "TP-Link", "Unknown"];

function rand(min, max) { return Math.floor(Math.random() * (max - min + 1)) + min; }
function randFloat(min, max) { return (Math.random() * (max - min) + min).toFixed(1); }
function randIP() { return `${rand(10,192)}.${rand(0,255)}.${rand(0,255)}.${rand(1,254)}`; }
function randMAC() { return Array.from({length:6}, () => rand(0,255).toString(16).padStart(2,'0')).join(':'); }
function randHex(len) { return Array.from({length:len}, () => rand(0,15).toString(16)).join(''); }

const ALERT_COLORS = {
  CRITICAL: { bg: 'rgba(255,45,45,0.12)', border: '#ff2d2d', text: '#ff6b6b', dot: '#ff2d2d', glow: '0 0 12px rgba(255,45,45,0.4)' },
  WARNING:  { bg: 'rgba(255,170,0,0.10)', border: '#ffaa00', text: '#ffc947', dot: '#ffaa00', glow: '0 0 12px rgba(255,170,0,0.3)' },
  INFO:     { bg: 'rgba(0,210,180,0.08)', border: '#00d2b4', text: '#00e8c8', dot: '#00d2b4', glow: '0 0 12px rgba(0,210,180,0.25)' },
};

const THREAT_LEVELS = {
  PORT_SCAN: 'CRITICAL', ARP_SPOOF: 'CRITICAL', ICMP_FLOOD: 'WARNING',
  DNS_ANOMALY: 'INFO', BEACON: 'INFO', VOL_SPIKE: 'WARNING',
  NULL_SCAN: 'WARNING', XMAS_SCAN: 'WARNING',
};

function generateAlert() {
  const type = THREAT_TYPES[rand(0, THREAT_TYPES.length - 1)];
  const level = THREAT_LEVELS[type];
  const src = randIP();
  const dst = randIP();
  const details = {
    PORT_SCAN: `SYN scan: ${rand(20,120)} ports in ${randFloat(1,8)}s`,
    ARP_SPOOF: `IP ${randIP()} MAC changed ${randHex(2)}:${randHex(2)} → ${randHex(2)}:${randHex(2)}`,
    ICMP_FLOOD: `${rand(100,500)} ICMP echo req/sec`,
    DNS_ANOMALY: `Query length ${rand(51,120)} chars — possible tunneling`,
    BEACON: `Regular interval ${rand(30,300)}s ±${rand(1,5)}s jitter`,
    VOL_SPIKE: `${rand(3,9)}× baseline — ${rand(800,9000)} pkt/s`,
    NULL_SCAN: `TCP NULL flags to ${rand(5,40)} ports`,
    XMAS_SCAN: `FIN+PSH+URG flags detected on ${rand(3,20)} ports`,
  };
  return {
    id: Math.random().toString(36).slice(2),
    ts: new Date(),
    type, level, src, dst,
    detail: details[type],
  };
}

function generateHost() {
  const ip = randIP();
  return {
    ip,
    mac: randMAC(),
    vendor: VENDORS[rand(0, VENDORS.length - 1)],
    pkts: rand(100, 50000),
    bytes: rand(10000, 50000000),
    firstSeen: new Date(Date.now() - rand(60000, 3600000)),
    lastSeen: new Date(),
    threat: Math.random() > 0.75,
  };
}

function formatBytes(b) {
  if (b > 1e6) return `${(b/1e6).toFixed(1)}MB`;
  if (b > 1e3) return `${(b/1e3).toFixed(1)}KB`;
  return `${b}B`;
}
function timeAgo(d) {
  const s = Math.floor((Date.now() - d) / 1000);
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s/60)}m ago`;
  return `${Math.floor(s/3600)}h ago`;
}
function fmtTime(d) {
  return d.toTimeString().slice(0,8);
}

// ── Spark Line ──────────────────────────────────────────────────
function SparkLine({ data, color, height = 40, width = 120 }) {
  if (!data || data.length < 2) return null;
  const max = Math.max(...data, 1);
  const pts = data.map((v, i) => {
    const x = (i / (data.length - 1)) * width;
    const y = height - (v / max) * (height - 4);
    return `${x},${y}`;
  }).join(' ');
  const area = `0,${height} ${pts} ${width},${height}`;
  return (
    <svg width={width} height={height} style={{display:'block'}}>
      <defs>
        <linearGradient id={`sg-${color.replace('#','')}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.5"/>
          <stop offset="100%" stopColor={color} stopOpacity="0.02"/>
        </linearGradient>
      </defs>
      <polygon points={area} fill={`url(#sg-${color.replace('#','')})`}/>
      <polyline points={pts} fill="none" stroke={color} strokeWidth="1.5" strokeLinejoin="round"/>
    </svg>
  );
}

// ── Radial Threat Gauge ──────────────────────────────────────────
function ThreatGauge({ level }) {
  const pct = Math.min(level / 100, 1);
  const r = 38, cx = 48, cy = 48;
  const circ = 2 * Math.PI * r;
  const dash = pct * circ * 0.75;
  const gap = circ * 0.25;
  const color = level > 70 ? '#ff2d2d' : level > 40 ? '#ffaa00' : '#00d2b4';
  const label = level > 70 ? 'HIGH' : level > 40 ? 'MED' : 'LOW';
  return (
    <svg width="96" height="96" style={{transform:'rotate(135deg)'}}>
      <circle cx={cx} cy={cy} r={r} fill="none" stroke="rgba(255,255,255,0.06)" strokeWidth="7"
        strokeDasharray={`${circ * 0.75} ${circ * 0.25}`} strokeLinecap="round"/>
      <circle cx={cx} cy={cy} r={r} fill="none" stroke={color} strokeWidth="7"
        strokeDasharray={`${dash} ${circ - dash}`}
        strokeLinecap="round"
        style={{filter:`drop-shadow(0 0 6px ${color})`, transition:'stroke-dasharray 0.5s ease, stroke 0.5s ease'}}/>
      <text x={cx} y={cy + 2} textAnchor="middle" dominantBaseline="middle"
        style={{fill:'white', fontSize:'13px', fontFamily:'monospace', fontWeight:'bold', transform:'rotate(-135deg)', transformOrigin:`${cx}px ${cy}px`}}>
        {level}
      </text>
      <text x={cx} y={cy + 16} textAnchor="middle"
        style={{fill:color, fontSize:'8px', fontFamily:'monospace', transform:'rotate(-135deg)', transformOrigin:`${cx}px ${cy}px`, letterSpacing:'2px'}}>
        {label}
      </text>
    </svg>
  );
}

// ── Protocol Bar ─────────────────────────────────────────────────
function ProtoBar({ proto, count, max, color }) {
  const pct = Math.max((count / max) * 100, 2);
  return (
    <div style={{display:'flex', alignItems:'center', gap:'8px', marginBottom:'6px'}}>
      <span style={{width:'52px', fontSize:'10px', fontFamily:'monospace', color:'#8899aa', textAlign:'right'}}>{proto}</span>
      <div style={{flex:1, height:'6px', background:'rgba(255,255,255,0.05)', borderRadius:'3px', overflow:'hidden'}}>
        <div style={{width:`${pct}%`, height:'100%', background:color, borderRadius:'3px',
          boxShadow:`0 0 6px ${color}`, transition:'width 0.6s ease'}}/>
      </div>
      <span style={{width:'44px', fontSize:'10px', fontFamily:'monospace', color:'#aabbcc'}}>{count.toLocaleString()}</span>
    </div>
  );
}

// ── Packet Stream ─────────────────────────────────────────────────
function PacketStream({ packets }) {
  return (
    <div style={{fontFamily:'monospace', fontSize:'10px', lineHeight:'1.7', overflow:'hidden', height:'100%'}}>
      {packets.slice(0,14).map((p, i) => (
        <div key={p.id} style={{
          display:'flex', gap:'10px', padding:'1px 0',
          opacity: 1 - i * 0.055,
          animation: i === 0 ? 'fadeSlideIn 0.3s ease' : 'none',
          borderBottom:'1px solid rgba(255,255,255,0.03)'
        }}>
          <span style={{color:'#445566', width:'60px', flexShrink:0}}>{fmtTime(p.ts)}</span>
          <span style={{
            width:'44px', flexShrink:0, textAlign:'center', borderRadius:'2px', padding:'0 3px',
            background: p.proto === 'TCP' ? 'rgba(0,160,255,0.15)' :
                        p.proto === 'UDP' ? 'rgba(180,100,255,0.15)' :
                        p.proto === 'ARP' ? 'rgba(255,170,0,0.15)' :
                        p.proto === 'ICMP' ? 'rgba(255,80,80,0.15)' : 'rgba(100,100,100,0.15)',
            color: p.proto === 'TCP' ? '#00a0ff' :
                   p.proto === 'UDP' ? '#b464ff' :
                   p.proto === 'ARP' ? '#ffaa00' :
                   p.proto === 'ICMP' ? '#ff5050' : '#778899'
          }}>{p.proto}</span>
          <span style={{color:'#6688aa', width:'108px', flexShrink:0}}>{p.src}</span>
          <span style={{color:'#334455'}}>→</span>
          <span style={{color:'#7799bb', width:'108px', flexShrink:0}}>{p.dst}</span>
          <span style={{color:'#445566', width:'42px', flexShrink:0, textAlign:'right'}}>{p.len}B</span>
          {p.flags && <span style={{color:'#334f66', fontSize:'9px'}}>[{p.flags.join(',')}]</span>}
        </div>
      ))}
    </div>
  );
}

// ── Main Dashboard ────────────────────────────────────────────────
export default function App() {
  const [running, setRunning] = useState(true);
  const [elapsed, setElapsed] = useState(0);
  const [alerts, setAlerts] = useState(() => Array.from({length:6}, generateAlert));
  const [hosts, setHosts] = useState(() => Array.from({length:8}, generateHost));
  const [packets, setPackets] = useState([]);
  const [pps, setPps] = useState(0);
  const [totalPkts, setTotalPkts] = useState(0);
  const [totalBytes, setTotalBytes] = useState(0);
  const [threatLevel, setThreatLevel] = useState(22);
  const [ppsHistory, setPpsHistory] = useState(Array.from({length:30}, () => rand(80,180)));
  const [protoStats, setProtoStats] = useState({TCP:4200,UDP:1800,ICMP:320,ARP:180,DNS:560,HTTPS:2100,HTTP:890,UNKNOWN:140});
  const [activeTab, setActiveTab] = useState('stream');
  const [critCount, setCritCount] = useState(0);
  const [warnCount, setWarnCount] = useState(0);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [iface] = useState('eth0');
  const startRef = useRef(Date.now());
  const tickRef = useRef(null);

  const tick = useCallback(() => {
    if (!running) return;
    const newPps = rand(60, 420);
    const newBytes = rand(30000, 180000);
    setElapsed(Math.floor((Date.now() - startRef.current) / 1000));
    setPps(newPps);
    setTotalPkts(p => p + newPps);
    setTotalBytes(b => b + newBytes);
    setPpsHistory(h => [...h.slice(1), newPps]);

    // New packets
    const newPkts = Array.from({length: rand(2,6)}, () => ({
      id: Math.random().toString(36).slice(2),
      ts: new Date(),
      proto: PROTOCOLS[rand(0, PROTOCOLS.length-1)],
      src: randIP(),
      dst: randIP(),
      len: rand(40, 1500),
      flags: Math.random() > 0.6 ? [['SYN'],['ACK'],['FIN'],['RST'],['PSH']][rand(0,4)] : null,
    }));
    setPackets(p => [...newPkts, ...p].slice(0, 40));

    // Proto stats
    setProtoStats(s => {
      const k = PROTOCOLS[rand(0, PROTOCOLS.length-1)];
      return {...s, [k]: s[k] + rand(1, 30)};
    });

    // Occasional new alert
    if (Math.random() > 0.82) {
      const a = generateAlert();
      setAlerts(prev => [a, ...prev].slice(0, 50));
      if (a.level === 'CRITICAL') {
        setCritCount(c => c + 1);
        setThreatLevel(t => Math.min(t + rand(8,18), 100));
      } else if (a.level === 'WARNING') {
        setWarnCount(c => c + 1);
        setThreatLevel(t => Math.min(t + rand(2,7), 100));
      }
    } else {
      setThreatLevel(t => Math.max(t - 1, 10)); // Threat level decays over time
    }

    // Occasional new host
    if (Math.random() > 0.93) {
      setHosts(prev => [generateHost(), ...prev].slice(0, 20)); // Prepend new host and slice
    }

    // Update host packet counts
    setHosts(prev => prev.map(h => Math.random() > 0.5 ? {...h, pkts: h.pkts + rand(1,50), lastSeen: new Date()} : h)); // This modifies prev, wait no it maps it.
  }, [running]);

  useEffect(() => {
    tickRef.current = setInterval(tick, 600);
    return () => clearInterval(tickRef.current);
  }, [tick]);

  const fmtElapsed = (s) => {
    const h = String(Math.floor(s/3600)).padStart(2,'0');
    const m = String(Math.floor((s%3600)/60)).padStart(2,'0');
    const sec = String(s%60).padStart(2,'0');
    return `${h}:${m}:${sec}`;
  };

  const protoMax = Math.max(...Object.values(protoStats), 1);
  const protoColors = {TCP:'#00a0ff',UDP:'#b464ff',ICMP:'#ff5050',ARP:'#ffaa00',DNS:'#00d2b4',HTTPS:'#44dd88',HTTP:'#ff8844',UNKNOWN:'#556677'};

  const topTalkers = [...hosts].sort((a,b) => b.pkts - a.pkts).slice(0,5);
  const totalHostPkts = topTalkers.reduce((a,h) => a + h.pkts, 0) || 1;

  return (
    <div style={{
      background:'#060c14',
      minHeight:'100vh',
      fontFamily:'"JetBrains Mono", "Fira Code", "Cascadia Code", monospace',
      color:'#c8d8e8',
      padding:'0',
      overflow:'hidden',
      position:'relative',
    }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;500;700&family=Orbitron:wght@400;700;900&display=swap');
        * { box-sizing: border-box; margin: 0; padding: 0; }
        ::-webkit-scrollbar { width: 4px; }
        ::-webkit-scrollbar-track { background: #0a1220; }
        ::-webkit-scrollbar-thumb { background: #1e3050; border-radius: 2px; }
        @keyframes fadeSlideIn { from { opacity:0; transform:translateY(-8px); } to { opacity:1; transform:translateY(0); } }
        @keyframes pulse { 0%,100% { opacity:1; } 50% { opacity:0.4; } }
        @keyframes scanline {
          0% { transform: translateY(-100%); }
          100% { transform: translateY(100vh); }
        }
        @keyframes blink { 0%,100%{opacity:1} 50%{opacity:0} }
        @keyframes shimmer { 0%{background-position:-200px 0} 100%{background-position:200px 0} }
        .alert-row { transition: background 0.2s; cursor: pointer; }
        .alert-row:hover { background: rgba(255,255,255,0.04) !important; }
        .tab-btn { background:none; border:none; cursor:pointer; transition: all 0.2s; }
        .tab-btn:hover { color: #00d2b4 !important; }
        .ctrl-btn { cursor:pointer; transition: all 0.15s; border:none; }
        .ctrl-btn:hover { filter: brightness(1.3); transform: scale(1.05); }
        .host-row { transition: background 0.2s; }
        .host-row:hover { background: rgba(0,210,180,0.05) !important; }
      `}</style>

      {/* Scanline overlay */}
      <div style={{
        position:'fixed', inset:0, pointerEvents:'none', zIndex:999,
        background:'repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(0,0,0,0.03) 2px, rgba(0,0,0,0.03) 4px)',
      }}/>

      {/* Grid bg */}
      <div style={{
        position:'fixed', inset:0, pointerEvents:'none',
        backgroundImage:'linear-gradient(rgba(0,210,180,0.03) 1px, transparent 1px), linear-gradient(90deg, rgba(0,210,180,0.03) 1px, transparent 1px)',
        backgroundSize:'40px 40px',
      }}/>

      {/* Corner glows */}
      <div style={{position:'fixed',top:0,left:0,width:'300px',height:'300px',background:'radial-gradient(circle, rgba(0,100,200,0.08) 0%, transparent 70%)',pointerEvents:'none'}}/>
      <div style={{position:'fixed',bottom:0,right:0,width:'300px',height:'300px',background:'radial-gradient(circle, rgba(0,210,180,0.06) 0%, transparent 70%)',pointerEvents:'none'}}/>

      {/* ── HEADER ── */}
      <div style={{
        background:'rgba(6,12,20,0.95)',
        borderBottom:'1px solid rgba(0,210,180,0.15)',
        padding:'10px 20px',
        display:'flex', alignItems:'center', justifyContent:'space-between',
        backdropFilter:'blur(10px)',
        position:'sticky', top:0, zIndex:100,
      }}>
        <div style={{display:'flex', alignItems:'center', gap:'16px'}}>
          {/* Logo */}
          <div style={{display:'flex', alignItems:'center', gap:'10px'}}>
            <svg width="32" height="32" viewBox="0 0 32 32">
              <polygon points="16,2 30,28 2,28" fill="none" stroke="#00d2b4" strokeWidth="1.5" style={{filter:'drop-shadow(0 0 4px #00d2b4)'}}/>
              <circle cx="16" cy="16" r="4" fill="#00d2b4" style={{filter:'drop-shadow(0 0 6px #00d2b4)'}}/>
              <line x1="16" y1="2" x2="16" y2="12" stroke="#00d2b4" strokeWidth="1" opacity="0.5"/>
              <line x1="16" y1="20" x2="16" y2="28" stroke="#00d2b4" strokeWidth="1" opacity="0.5"/>
              <line x1="2" y1="28" x2="12" y2="21" stroke="#00d2b4" strokeWidth="1" opacity="0.5"/>
              <line x1="20" y1="21" x2="30" y2="28" stroke="#00d2b4" strokeWidth="1" opacity="0.5"/>
            </svg>
            <div>
              <div style={{fontFamily:'Orbitron, monospace', fontSize:'15px', fontWeight:'900', letterSpacing:'3px', color:'#00d2b4', lineHeight:1, textShadow:'0 0 12px rgba(0,210,180,0.5)'}}>
                PACKET<span style={{color:'#ff4444'}}>·</span>REAPER
              </div>
              <div style={{fontSize:'9px', color:'#334d66', letterSpacing:'2px', marginTop:'1px'}}>NETWORK THREAT ANALYZER v1.0</div>
            </div>
          </div>

          <div style={{width:'1px', height:'32px', background:'rgba(255,255,255,0.08)'}}/>

          {/* Status */}
          <div style={{display:'flex', alignItems:'center', gap:'6px'}}>
            <div style={{
              width:'7px', height:'7px', borderRadius:'50%',
              background: running ? '#00d2b4' : '#ff4444',
              boxShadow: running ? '0 0 8px #00d2b4' : '0 0 8px #ff4444',
              animation: running ? 'pulse 1.5s infinite' : 'none',
            }}/>
            <span style={{fontSize:'10px', color: running ? '#00d2b4' : '#ff4444', letterSpacing:'1px'}}>
              {running ? 'CAPTURING' : 'PAUSED'}
            </span>
          </div>

          <div style={{fontSize:'10px', color:'#445566'}}>
            <span style={{color:'#667788'}}>IFACE</span> <span style={{color:'#aac0d0'}}>{iface}</span>
          </div>
          <div style={{fontSize:'10px', color:'#445566'}}>
            <span style={{color:'#667788'}}>UPTIME</span> <span style={{color:'#aac0d0', fontVariantNumeric:'tabular-nums'}}>{fmtElapsed(elapsed)}</span>
          </div>
        </div>

        {/* Right controls */}
        <div style={{display:'flex', alignItems:'center', gap:'12px'}}>
          <div style={{display:'flex', gap:'12px', fontSize:'10px'}}>
            <div style={{textAlign:'center'}}>
              <div style={{color:'#ff2d2d', fontSize:'16px', fontWeight:'bold', fontVariantNumeric:'tabular-nums', textShadow:'0 0 8px rgba(255,45,45,0.5)'}}>{critCount}</div>
              <div style={{color:'#445566', letterSpacing:'1px'}}>CRIT</div>
            </div>
            <div style={{textAlign:'center'}}>
              <div style={{color:'#ffaa00', fontSize:'16px', fontWeight:'bold', fontVariantNumeric:'tabular-nums', textShadow:'0 0 8px rgba(255,170,0,0.4)'}}>{warnCount}</div>
              <div style={{color:'#445566', letterSpacing:'1px'}}>WARN</div>
            </div>
            <div style={{textAlign:'center'}}>
              <div style={{color:'#00d2b4', fontSize:'16px', fontWeight:'bold', fontVariantNumeric:'tabular-nums'}}>{hosts.length}</div>
              <div style={{color:'#445566', letterSpacing:'1px'}}>HOSTS</div>
            </div>
          </div>

          <div style={{width:'1px', height:'32px', background:'rgba(255,255,255,0.08)'}}/>

          <button className="ctrl-btn" onClick={() => setRunning(r => !r)} style={{
            padding:'6px 14px', fontSize:'10px', letterSpacing:'1px', borderRadius:'3px',
            background: running ? 'rgba(255,68,68,0.15)' : 'rgba(0,210,180,0.15)',
            border: `1px solid ${running ? '#ff4444' : '#00d2b4'}`,
            color: running ? '#ff6666' : '#00d2b4',
          }}>
            {running ? '⏸ PAUSE' : '▶ RESUME'}
          </button>
          <button className="ctrl-btn" onClick={() => { setAlerts([]); setCritCount(0); setWarnCount(0); setThreatLevel(10); }} style={{
            padding:'6px 14px', fontSize:'10px', letterSpacing:'1px', borderRadius:'3px',
            background:'rgba(255,255,255,0.04)', border:'1px solid rgba(255,255,255,0.1)', color:'#667788',
          }}>
            ↺ CLEAR
          </button>
        </div>
      </div>

      {/* ── MAIN GRID ── */}
      <div style={{display:'grid', gridTemplateColumns:'220px 1fr 300px', gridTemplateRows:'auto 1fr auto', gap:'1px', background:'rgba(0,210,180,0.06)', height:'calc(100vh - 57px)'}}>

        {/* ── LEFT SIDEBAR ── */}
        <div style={{background:'#060c14', gridRow:'1 / 4', display:'flex', flexDirection:'column', gap:'1px'}}>

          {/* Threat Gauge */}
          <div style={{background:'#080f1a', padding:'16px', textAlign:'center', borderBottom:'1px solid rgba(0,210,180,0.08)'}}>
            <div style={{fontSize:'9px', letterSpacing:'3px', color:'#334d66', marginBottom:'8px'}}>THREAT LEVEL</div>
            <div style={{display:'flex', justifyContent:'center'}}>
              <ThreatGauge level={threatLevel}/>
            </div>
          </div>

          {/* Live Stats */}
          <div style={{background:'#080f1a', padding:'14px', borderBottom:'1px solid rgba(0,210,180,0.08)'}}>
            <div style={{fontSize:'9px', letterSpacing:'3px', color:'#334d66', marginBottom:'10px'}}>LIVE METRICS</div>
            {[
              {label:'PKT/SEC', value: pps.toLocaleString(), color:'#00d2b4', history: ppsHistory},
              {label:'TOTAL PKTS', value: (totalPkts/1000).toFixed(1)+'K', color:'#4488ff'},
              {label:'TOTAL DATA', value: formatBytes(totalBytes), color:'#b464ff'},
              {label:'ALERTS', value: alerts.length, color:'#ff6b6b'},
            ].map(m => (
              <div key={m.label} style={{marginBottom:'10px'}}>
                <div style={{display:'flex', justifyContent:'space-between', alignItems:'baseline', marginBottom:'3px'}}>
                  <span style={{fontSize:'9px', color:'#445566', letterSpacing:'1px'}}>{m.label}</span>
                  <span style={{fontSize:'14px', fontWeight:'bold', color:m.color, fontVariantNumeric:'tabular-nums', textShadow:`0 0 8px ${m.color}55`}}>{m.value}</span>
                </div>
                {m.history && <SparkLine data={m.history} color={m.color} height={28} width={188}/>}
              </div>
            ))}
          </div>

          {/* Protocol Breakdown */}
          <div style={{background:'#080f1a', padding:'14px', flex:1, overflow:'auto'}}>
            <div style={{fontSize:'9px', letterSpacing:'3px', color:'#334d66', marginBottom:'10px'}}>PROTOCOLS</div>
            {Object.entries(protoStats)
              .sort((a,b) => b[1]-a[1])
              .map(([k,v]) => (
                <ProtoBar key={k} proto={k} count={v} max={protoMax} color={protoColors[k] || '#556677'}/>
              ))
            }
          </div>
        </div>

        {/* ── CENTER TOP: ALERT MODAL / INFO ── */}
        {selectedAlert && (
          <div style={{
            position:'fixed', inset:0, background:'rgba(0,0,0,0.7)', zIndex:500,
            display:'flex', alignItems:'center', justifyContent:'center',
            backdropFilter:'blur(4px)',
          }} onClick={() => setSelectedAlert(null)}>
            <div style={{
              background:'#0a1220', border:`1px solid ${ALERT_COLORS[selectedAlert.level].border}`,
              borderRadius:'4px', padding:'24px', width:'480px', maxWidth:'90vw',
              boxShadow:`0 0 40px ${ALERT_COLORS[selectedAlert.level].glow}`,
              animation:'fadeSlideIn 0.2s ease',
            }} onClick={e => e.stopPropagation()}>
              <div style={{display:'flex', justifyContent:'space-between', alignItems:'flex-start', marginBottom:'16px'}}>
                <div>
                  <div style={{fontSize:'9px', letterSpacing:'3px', color: ALERT_COLORS[selectedAlert.level].text, marginBottom:'4px'}}>{selectedAlert.level}</div>
                  <div style={{fontSize:'18px', fontWeight:'bold', color:'#e0f0ff', fontFamily:'Orbitron, monospace'}}>{selectedAlert.type}</div>
                </div>
                <button onClick={() => setSelectedAlert(null)} style={{background:'none', border:'none', color:'#445566', cursor:'pointer', fontSize:'16px'}}>✕</button>
              </div>
              {[
                {k:'Timestamp', v: selectedAlert.ts.toISOString()},
                {k:'Source IP', v: selectedAlert.src},
                {k:'Destination', v: selectedAlert.dst},
                {k:'Detail', v: selectedAlert.detail},
              ].map(row => (
                <div key={row.k} style={{display:'flex', gap:'12px', padding:'8px 0', borderBottom:'1px solid rgba(255,255,255,0.05)'}}>
                  <span style={{width:'90px', flexShrink:0, fontSize:'10px', color:'#445566', letterSpacing:'1px'}}>{row.k}</span>
                  <span style={{fontSize:'11px', color:'#aac8e0'}}>{row.v}</span>
                </div>
              ))}
              <div style={{marginTop:'16px', fontSize:'10px', color:'#334455', textAlign:'center'}}>Click outside to close</div>
            </div>
          </div>
        )}

        {/* ── CENTER: MAIN PANEL ── */}
        <div style={{background:'#060c14', display:'flex', flexDirection:'column', overflow:'hidden'}}>

          {/* Tab bar */}
          <div style={{display:'flex', gap:'0', borderBottom:'1px solid rgba(0,210,180,0.1)', background:'#080f1a', padding:'0 16px'}}>
            {[['stream','PACKET STREAM'],['hosts','HOST TABLE'],['alerts','ALL ALERTS']].map(([id, label]) => (
              <button key={id} className="tab-btn" onClick={() => setActiveTab(id)} style={{
                padding:'10px 16px', fontSize:'9px', letterSpacing:'2px',
                color: activeTab === id ? '#00d2b4' : '#445566',
                borderBottom: activeTab === id ? '2px solid #00d2b4' : '2px solid transparent',
                marginBottom:'-1px',
              }}>{label}</button>
            ))}
          </div>

          {/* Tab content */}
          <div style={{flex:1, overflow:'auto', padding:'14px 16px'}}>
            {activeTab === 'stream' && (
              <PacketStream packets={packets}/>
            )}
            {activeTab === 'hosts' && (
              <div>
                <div style={{display:'grid', gridTemplateColumns:'110px 130px 1fr 70px 80px 80px', gap:'8px', padding:'6px 8px', fontSize:'9px', letterSpacing:'2px', color:'#334d66', borderBottom:'1px solid rgba(255,255,255,0.05)', marginBottom:'4px'}}>
                  <span>IP ADDRESS</span><span>MAC</span><span>VENDOR</span><span>PKTS</span><span>BYTES</span><span>LAST SEEN</span>
                </div>
                {hosts.map(h => (
                  <div key={h.ip} className="host-row" style={{
                    display:'grid', gridTemplateColumns:'110px 130px 1fr 70px 80px 80px',
                    gap:'8px', padding:'7px 8px', fontSize:'10px',
                    borderBottom:'1px solid rgba(255,255,255,0.03)',
                    background: h.threat ? 'rgba(255,45,45,0.04)' : 'transparent',
                    borderLeft: h.threat ? '2px solid rgba(255,45,45,0.4)' : '2px solid transparent',
                  }}>
                    <span style={{color: h.threat ? '#ff6b6b' : '#7799bb', fontVariantNumeric:'tabular-nums'}}>{h.ip}</span>
                    <span style={{color:'#445566', fontSize:'9px'}}>{h.mac}</span>
                    <span style={{color:'#667788', fontSize:'9px'}}>{h.vendor}</span>
                    <span style={{color:'#aac0d0', fontVariantNumeric:'tabular-nums'}}>{h.pkts.toLocaleString()}</span>
                    <span style={{color:'#667788', fontSize:'9px'}}>{formatBytes(h.bytes)}</span>
                    <span style={{color:'#445566', fontSize:'9px'}}>{timeAgo(h.lastSeen)}</span>
                  </div>
                ))}
              </div>
            )}
            {activeTab === 'alerts' && (
              <div>
                {alerts.length === 0 && (
                  <div style={{textAlign:'center', padding:'40px', color:'#334455', fontSize:'11px'}}>No alerts detected</div>
                )}
                {alerts.map(a => {
                  const c = ALERT_COLORS[a.level];
                  return (
                    <div key={a.id} className="alert-row" onClick={() => setSelectedAlert(a)} style={{
                      display:'grid', gridTemplateColumns:'56px 72px 84px 110px 110px 1fr',
                      gap:'10px', padding:'7px 8px', fontSize:'10px',
                      borderBottom:'1px solid rgba(255,255,255,0.03)',
                      borderLeft:`2px solid ${c.border}`,
                      marginBottom:'2px', background: c.bg, borderRadius:'0 2px 2px 0',
                      animation:'fadeSlideIn 0.3s ease',
                    }}>
                      <span style={{color: c.text, fontSize:'9px', letterSpacing:'1px'}}>{a.level}</span>
                      <span style={{color:'#445566', fontSize:'9px'}}>{fmtTime(a.ts)}</span>
                      <span style={{color:'#889aaa', fontSize:'9px'}}>{a.type}</span>
                      <span style={{color:'#6688aa', fontVariantNumeric:'tabular-nums'}}>{a.src}</span>
                      <span style={{color:'#556677', fontVariantNumeric:'tabular-nums'}}>{a.dst}</span>
                      <span style={{color:'#778899', fontSize:'9px'}}>{a.detail}</span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>

        {/* ── RIGHT PANEL: LIVE ALERTS ── */}
        <div style={{background:'#060c14', gridRow:'1 / 4', display:'flex', flexDirection:'column', borderLeft:'1px solid rgba(0,210,180,0.06)'}}>
          <div style={{padding:'12px 14px', borderBottom:'1px solid rgba(0,210,180,0.08)', background:'#080f1a', display:'flex', justifyContent:'space-between', alignItems:'center'}}>
            <span style={{fontSize:'9px', letterSpacing:'3px', color:'#334d66'}}>LIVE ALERTS</span>
            <div style={{display:'flex', alignItems:'center', gap:'5px'}}>
              <div style={{width:'5px', height:'5px', borderRadius:'50%', background:'#ff2d2d', boxShadow:'0 0 6px #ff2d2d', animation:'pulse 1s infinite'}}/>
              <span style={{fontSize:'9px', color:'#ff6b6b'}}>{alerts.length}</span>
            </div>
          </div>
          <div style={{flex:1, overflow:'auto', padding:'8px'}}>
            {alerts.slice(0, 30).map((a, i) => {
              const c = ALERT_COLORS[a.level];
              return (
                <div key={a.id} className="alert-row" onClick={() => setSelectedAlert(a)}
                  style={{
                    padding:'8px 10px', marginBottom:'4px', borderRadius:'3px',
                    background: c.bg, border:`1px solid rgba(${a.level==='CRITICAL'?'255,45,45':a.level==='WARNING'?'255,170,0':'0,210,180'},0.2)`,
                    animation: i === 0 ? 'fadeSlideIn 0.3s ease' : 'none',
                    borderLeft:`3px solid ${c.border}`,
                  }}>
                  <div style={{display:'flex', justifyContent:'space-between', marginBottom:'3px'}}>
                    <span style={{fontSize:'9px', color: c.text, letterSpacing:'1px', fontWeight:'bold'}}>{a.type}</span>
                    <span style={{fontSize:'9px', color:'#334455'}}>{fmtTime(a.ts)}</span>
                  </div>
                  <div style={{fontSize:'9px', color:'#556677', marginBottom:'3px'}}>{a.src} → {a.dst}</div>
                  <div style={{fontSize:'9px', color:'#667788', lineHeight:'1.4'}}>{a.detail}</div>
                </div>
              );
            })}
          </div>
        </div>

        {/* ── BOTTOM BAR ── */}
        <div style={{
          gridColumn:'2 / 3', background:'#080f1a',
          borderTop:'1px solid rgba(0,210,180,0.08)',
          padding:'8px 16px', display:'flex', alignItems:'center', gap:'20px',
        }}>
          <div style={{fontSize:'9px', color:'#334455', letterSpacing:'2px'}}>TOP TALKERS</div>
          {topTalkers.map(h => {
            const pct = ((h.pkts / totalHostPkts) * 100).toFixed(1);
            return (
              <div key={h.ip} style={{display:'flex', alignItems:'center', gap:'6px'}}>
                <span style={{fontSize:'10px', color:'#4488ff', fontVariantNumeric:'tabular-nums'}}>{h.ip}</span>
                <div style={{width:'50px', height:'4px', background:'rgba(255,255,255,0.05)', borderRadius:'2px', overflow:'hidden'}}>
                  <div style={{width:`${pct}%`, height:'100%', background:'#4488ff', borderRadius:'2px', boxShadow:'0 0 4px #4488ff'}}/>
                </div>
                <span style={{fontSize:'9px', color:'#334455'}}>{pct}%</span>
              </div>
            );
          })}
          <div style={{marginLeft:'auto', fontSize:'9px', color:'#223344'}}>
            BPF FILTER: <span style={{color:'#445566'}}>tcp or udp or arp or icmp</span>
          </div>
        </div>
      </div>
    </div>
  );
}
