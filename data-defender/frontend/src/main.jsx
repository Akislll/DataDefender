import React, { useMemo, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { ShieldCheck, ScanSearch, KeyRound, LockKeyhole, AlertTriangle, CheckCircle2, Eye, EyeOff, ArrowUpRight, Fingerprint, Activity, Info } from 'lucide-react';
import './style.css';

const API = 'http://localhost:8080';

function mask(value, keep = 2) {
  if (value.length <= keep) return '•'.repeat(value.length);
  return value.slice(0, keep) + '•'.repeat(Math.max(4, value.length - keep));
}
function scanText(text) {
  const patterns = [
    { type: 'Email address', re: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, severity: 'Medium', advice: 'Avoid publishing personal email addresses. Use aliases for public registrations.' },
    { type: 'Phone number', re: /(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{9}(?!\d)/g, severity: 'High', advice: 'Remove phone numbers from public documents and restrict who can view them.' },
    { type: 'Aadhaar-like number', re: /(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)/g, severity: 'Critical', advice: 'Do not share identity numbers publicly. Mask them and use official secure channels.' },
    { type: 'Payment-card-like number', re: /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g, severity: 'Critical', advice: 'Never expose payment-card numbers. Remove the value and contact the issuer if exposed.' },
    { type: 'PAN-like identifier', re: /\b[A-Z]{5}\d{4}[A-Z]\b/g, severity: 'High', advice: 'Treat tax identifiers as sensitive personal information.' }
  ];
  const found = [];
  for (const p of patterns) {
    for (const m of text.matchAll(p.re)) {
      const raw = m[0];
      // Avoid reporting the same numeric span under multiple generic patterns.
      if (found.some(x => x.start === m.index && x.end === m.index + raw.length)) continue;
      found.push({ type: p.type, severity: p.severity, preview: mask(raw.replace(/\s/g, ''), p.type === 'Email address' ? 2 : 2), advice: p.advice, start: m.index, end: m.index + raw.length });
    }
  }
  return found.sort((a,b) => a.start - b.start);
}
function estimateStrength(password) {
  if (!password) return { label: 'Not assessed', score: 0, notes: ['Enter a password to assess it locally.'] };
  let score = 0; const notes = [];
  if (password.length >= 12) score += 2; else if (password.length >= 8) score += 1; else notes.push('Use at least 12 characters.');
  if (/[a-z]/.test(password)) score++;
  if (/[A-Z]/.test(password)) score++;
  if (/\d/.test(password)) score++;
  if (/[^A-Za-z0-9]/.test(password)) score++;
  if (/(.)\1{2,}/.test(password)) { score -= 2; notes.push('Avoid repeated characters.'); }
  if (/password|qwerty|letmein|admin|welcome|123456/i.test(password)) { score = 0; notes.push('This contains a widely used password pattern.'); }
  if (password.length < 12) notes.push('Longer passphrases are generally harder to guess.');
  if (!notes.length) notes.push('Good composition. A unique passphrase is more important than arbitrary complexity rules.');
  score = Math.max(0, Math.min(6, score));
  return { label: score >= 5 ? 'Strong' : score >= 3 ? 'Moderate' : 'Weak', score, notes };
}
async function sha1Hex(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest('SHA-1', bytes);
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

function App() {
  const [tab, setTab] = useState('privacy');
  const [textValue, setTextValue] = useState('Contact: alex@example.com\nPhone: 9876543210\nIdentity reference: 1234 5678 9012');
  const [scanned, setScanned] = useState(false);
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [breachState, setBreachState] = useState('idle');
  const [breachCount, setBreachCount] = useState(null);
  const [error, setError] = useState('');
  const findings = useMemo(() => scanned ? scanText(textValue) : [], [scanned, textValue]);
  const strength = useMemo(() => estimateStrength(password), [password]);
  const risk = findings.some(f => f.severity === 'Critical') ? 'High' : findings.some(f => f.severity === 'High') ? 'Elevated' : findings.length ? 'Moderate' : 'No matches';

  async function checkBreach() {
    if (!password) return;
    setBreachState('checking'); setBreachCount(null); setError('');
    try {
      const hash = await sha1Hex(password);
      const prefix = hash.slice(0, 5), suffix = hash.slice(5);
      const response = await fetch(`${API}/api/v1/passwords/range/${prefix}`);
      if (!response.ok) throw new Error('Lookup service is unavailable. Try again later.');
      const body = await response.text();
      const match = body.split(/\r?\n/).map(line => line.split(':')).find(parts => parts[0]?.toUpperCase() === suffix);
      setBreachCount(match ? Number(match[1]) : 0);
      setBreachState('done');
    } catch (e) { setError(e.message || 'Could not complete the lookup.'); setBreachState('error'); }
  }

  return <div className="app-shell">
    <header className="topbar"><div className="brand"><div className="brand-mark"><ShieldCheck size={21}/></div><div><div className="brand-name">DATA DEFENDER</div><div className="brand-sub">PERSONAL SECURITY WORKSPACE</div></div></div><div className="top-status"><span className="status-dot"/> LOCAL-FIRST MODE <span className="divider"/> <span>HACKATHON BUILD 01</span></div></header>
    <main className="layout">
      <section className="hero"><div><div className="eyebrow"><span/> PRIVACY SHOULD BE THE DEFAULT</div><h1>Your data.<br/><em>Your control.</em></h1><p className="hero-copy">A practical security checkup for the information you share and the passwords you rely on. Scan locally, understand the risk, take action.</p><div className="hero-pills"><span><LockKeyhole size={14}/> Private by design</span><span><Activity size={14}/> Evidence-led checks</span><span><Fingerprint size={14}/> No account required</span></div></div><div className="hero-art"><div className="orbit orbit-one"/><div className="orbit orbit-two"/><div className="shield-large"><ShieldCheck size={76} strokeWidth={1.25}/></div><div className="float-card card-a"><span className="mini-dot green"/> LOCAL SCAN <b>ACTIVE</b></div><div className="float-card card-b"><LockKeyhole size={14}/> DATA STAYS HERE</div></div></section>
      <section className="workspace">
        <div className="section-head"><div><div className="eyebrow muted">SECURITY CHECKUP / 01</div><h2>Assess your exposure</h2></div><div className="privacy-note"><LockKeyhole size={15}/> Raw text and passwords stay in this browser.</div></div>
        <div className="tabs"><button className={tab==='privacy'?'active':''} onClick={()=>setTab('privacy')}><ScanSearch size={16}/> Privacy scan</button><button className={tab==='password'?'active':''} onClick={()=>setTab('password')}><KeyRound size={16}/> Password check</button></div>
        {tab==='privacy' ? <div className="panel-grid"><div className="input-panel"><label className="field-label" htmlFor="sample">TEXT TO REVIEW <span>LOCAL ANALYSIS</span></label><textarea id="sample" maxLength={12000} value={textValue} onChange={e=>{setTextValue(e.target.value);setScanned(false)}} placeholder="Paste a sample of text you want to review..."/><div className="input-foot"><span>{textValue.length.toLocaleString()} / 12,000 characters</span><span>Nothing is uploaded</span></div><button className="primary-btn" onClick={()=>setScanned(true)}>Run privacy scan <ArrowUpRight size={17}/></button><p className="fine-print"><Info size={13}/> Use synthetic or redacted data during demos. This checks only the text you provide; it does not search the internet.</p></div>
          <div className="results-panel"><div className="result-top"><div><div className="field-label">SCAN SUMMARY</div><div className="result-title">{scanned ? (findings.length ? `${findings.length} potential match${findings.length===1?'':'es'}` : 'No patterns detected') : 'Awaiting scan'}</div></div><div className={`risk-badge ${scanned && findings.length ? 'risk-on':''}`}>{scanned ? risk.toUpperCase() : 'NOT RUN'}</div></div>{!scanned ? <div className="empty-state"><div className="empty-icon"><ScanSearch size={25}/></div><b>Ready when you are</b><p>Run a scan to see detected data patterns, masked previews and practical next steps.</p></div> : findings.length===0 ? <div className="empty-state success"><CheckCircle2 size={28}/><b>No supported patterns found</b><p>This is not proof that the text or identity has no exposure elsewhere.</p></div> : <div className="finding-list">{findings.map((f,i)=><div className="finding" key={`${f.type}-${f.start}-${i}`}><div className="finding-icon"><AlertTriangle size={16}/></div><div className="finding-main"><div className="finding-name">{f.type}<span className={`severity ${f.severity.toLowerCase()}`}>{f.severity}</span></div><code>{f.preview}</code><p>{f.advice}</p></div></div>)}</div>}</div></div>
        : <div className="password-layout"><div className="input-panel"><label className="field-label" htmlFor="password">PASSWORD TO ASSESS <span>LOCAL ONLY</span></label><div className="password-wrap"><input id="password" type={showPassword?'text':'password'} autoComplete="new-password" value={password} onChange={e=>{setPassword(e.target.value);setBreachState('idle');setBreachCount(null)}} placeholder="Enter a test password"/><button aria-label={showPassword?'Hide password':'Show password'} onClick={()=>setShowPassword(!showPassword)}>{showPassword?<EyeOff size={17}/>:<Eye size={17}/>}</button></div><div className="strength-meter">{[1,2,3,4,5,6].map(n=><i key={n} className={strength.score>=n?'filled':''}/>)}</div><div className="strength-label">Estimated strength <b className={strength.label.toLowerCase().replace(' ','-')}>{strength.label}</b></div><ul className="advice-list">{strength.notes.map((n,i)=><li key={i}>{n}</li>)}</ul><button className="primary-btn" disabled={!password || breachState==='checking'} onClick={checkBreach}>{breachState==='checking'?'Checking…':'Check known password breach'} <ArrowUpRight size={17}/></button><p className="fine-print"><Info size={13}/> Password is hashed in your browser. Only the first 5 hash characters are sent for the k-anonymity lookup; matching happens here.</p></div>
          <div className="results-panel"><div className="field-label">KNOWN BREACH CHECK</div>{breachState==='idle' ? <div className="empty-state"><div className="empty-icon"><KeyRound size={25}/></div><b>Check against known compromised passwords</b><p>This uses the Pwned Passwords range service. Your password itself is never sent to the service or this backend.</p></div> : breachState==='checking' ? <div className="empty-state"><div className="spinner"/><b>Checking hash range</b><p>Comparing the matching hash suffix locally.</p></div> : breachState==='error' ? <div className="empty-state"><AlertTriangle size={27}/><b>Lookup unavailable</b><p>{error}</p></div> : breachCount>0 ? <div className="empty-state danger"><AlertTriangle size={30}/><b>Found in known password corpus</b><div className="breach-count">{breachCount.toLocaleString()} <small>observed occurrences</small></div><p>Do not use this password. Change it anywhere it has been reused.</p></div> : <div className="empty-state success"><CheckCircle2 size={30}/><b>No match in this corpus</b><p>This does not guarantee the password is safe or undisclosed. Use a unique password and MFA.</p></div>}</div></div>}
      </section>
      <section className="principles"><div className="section-head"><div><div className="eyebrow muted">BUILT INTO THE PRODUCT</div><h2>Security is not a feature. It is the foundation.</h2></div></div><div className="principle-grid"><article><span>01 / MINIMISE</span><h3>Collect less</h3><p>Raw content is processed in the browser and is not stored.</p></article><article><span>02 / PROTECT</span><h3>Expose less</h3><p>Password lookup uses a partial hash, not the password itself.</p></article><article><span>03 / EXPLAIN</span><h3>Show evidence</h3><p>Findings include the detected pattern and a practical action.</p></article><article><span>04 / BE HONEST</span><h3>State limits</h3><p>A clean scan is not proof that no personal data is exposed.</p></article></div></section>
    </main><footer><div className="footer-brand"><ShieldCheck size={17}/> DATA DEFENDER</div><span>Privacy-first prototype · No raw input persistence</span><span>Designed for responsible security awareness</span></footer>
  </div>;
}

createRoot(document.getElementById('root')).render(<React.StrictMode><App/></React.StrictMode>);
