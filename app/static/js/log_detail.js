'use strict';

// Log Search's entry viewer: one log row in plain English, with Previous/Next.
// The wording functions are pure (tests/test_log_detail.py runs them under
// node); only openLogDetail and below touch the page. A missing value is left
// out, and an action not listed here is shown as written, never guessed at.

// The verdict groups match app/conn_timeline.py; the UTM logs add their own words.
const DETAIL_ALLOWED = new Set(['accept', 'close', 'timeout', 'server-rst', 'client-rst', 'pass', 'passthrough']);
const DETAIL_BLOCKED = new Set(['deny', 'block', 'blocked', 'dropped']);

const SERVICE_NAMES = {
  HTTPS: 'secure web browsing', HTTP: 'web browsing', DNS: 'name lookup', SSH: 'remote command line',
  RDP: 'remote desktop', SMTP: 'email sending', SMTPS: 'email sending', IMAPS: 'email retrieval',
  SMB: 'file sharing', SAMBA: 'file sharing', NTP: 'clock sync', PING: 'ping', FTP: 'file transfer',
};

const PROTOCOLS = { 1: 'ICMP (ping and network messages)', 6: 'TCP', 17: 'UDP' };

const FIELD_LABELS = {
  action: 'Action', ap: 'Wireless access point', app: 'Application', appact: 'Application action',
  appcat: 'Application category', appid: 'Application ID', applist: 'Application filter profile',
  apprisk: 'Application risk', attack: 'Attack name', attackid: 'Attack ID', catdesc: 'Web category',
  channel: 'Wireless channel', date: 'Date', devid: 'Firewall serial number', devname: 'Firewall name',
  devtype: 'Device type', dstcity: 'Destination city', dstcountry: 'Destination country',
  dstintf: 'Destination interface', dstintfrole: 'Destination interface role', dstip: 'Destination address',
  dstname: 'Destination name', dstport: 'Destination port', duration: 'Duration (seconds)',
  eventtime: 'Event time (raw)', eventtype: 'Event type', hostname: 'Website', itime: 'Received by FortiAnalyzer',
  level: 'Severity level', logid: 'Log ID', msg: 'Message', osname: 'Operating system', policyid: 'Rule number',
  policyname: 'Rule name', policytype: 'Rule type', proto: 'Protocol number', rcvdbyte: 'Bytes received',
  rcvdpkt: 'Packets received', sentbyte: 'Bytes sent', sentpkt: 'Packets sent', service: 'Service',
  sessionid: 'Session ID', severity: 'Severity', srccity: 'Source city', srccountry: 'Source country',
  srcintf: 'Source interface', srcintfrole: 'Source interface role', srcip: 'Source address',
  srcmac: 'Source hardware address', srcname: 'Source name', srcport: 'Source port', srcssid: 'Wireless network',
  status: 'Status', subtype: 'Log subtype', time: 'Time', trandisp: 'Address translation',
  transip: 'Translated address', transport: 'Translated port', type: 'Log type', tz: 'Time zone',
  url: 'Web address path', user: 'User', utmaction: 'Security filter action', vd: 'Virtual domain (VDOM)',
  virus: 'Virus name',
};

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function detailEsc(str) {
  return String(str ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// The field as trimmed text, or '' when FortiAnalyzer sent nothing useful.
function val(row, name) {
  const v = row[name];
  if (v == null) return '';
  const s = String(v).trim();
  return s === 'N/A' ? '' : s;
}

function num(row, name) {
  const s = val(row, name);
  const n = Number(s);
  return s !== '' && Number.isFinite(n) && n >= 0 ? n : null;
}

function formatBytes(n) {
  if (n === null) return '';
  const units = ['bytes', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${i === 0 || v >= 10 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
}

function formatDuration(n) {
  if (n === null) return '';
  const h = Math.floor(n / 3600);
  const m = Math.floor((n % 3600) / 60);
  const s = Math.floor(n % 60);
  if (h) return `${h} hr ${m} min`;
  if (m) return `${m} min ${s} sec`;
  return `${s} sec`;
}

// The firewall's own local time, reformatted by hand so the browser's time zone
// never shifts it.
function formatWhen(row) {
  const raw = val(row, 'date') && val(row, 'time') ? `${val(row, 'date')} ${val(row, 'time')}` : val(row, 'itime');
  const m = raw.match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/);
  if (!m || !MONTHS[m[2] - 1]) return '';
  const hour = Number(m[4]);
  return `${MONTHS[m[2] - 1]} ${Number(m[3])}, ${m[1]} at ${hour % 12 || 12}:${m[5]}:${m[6]} ${hour < 12 ? 'AM' : 'PM'}`;
}

function endpoint(row, side) {
  const ip = val(row, `${side}ip`);
  const name = val(row, `${side}name`) || val(row, side === 'src' ? 'srchost' : 'dsthost');
  if (name && ip && name !== ip) return `${name} (${ip})`;
  return name || ip;
}

function country(row, side) {
  const c = val(row, `${side}country`);
  return c === 'Reserved' ? 'private network' : c;
}

function usingClause(row) {
  const service = val(row, 'service');
  const port = val(row, 'dstport');
  const friendly = SERVICE_NAMES[service.toUpperCase()];
  if (friendly) return `, using ${friendly} (${service}${port ? `, port ${port}` : ''})`;
  if (service) return `, using ${service}${port ? ` (port ${port})` : ''}`;
  return port ? `, on port ${port}` : '';
}

// tone drives the badge colour: allowed, blocked, warn or other.
function verdictFor(row, logtype) {
  const action = val(row, 'action').toLowerCase();
  if (logtype === 'event') {
    const status = val(row, 'status').toLowerCase();
    if (status === 'success') return { tone: 'allowed', label: 'SUCCEEDED' };
    if (status.startsWith('fail')) return { tone: 'warn', label: 'FAILED' };
    return { tone: 'other', label: (status || action || 'event').toUpperCase() };
  }
  if ((logtype === 'attack' || logtype === 'virus')
      && (DETAIL_ALLOWED.has(action) || action === 'detected' || action === 'monitored')) {
    return { tone: 'warn', label: 'DETECTED, NOT BLOCKED' };
  }
  if (DETAIL_BLOCKED.has(action)) return { tone: 'blocked', label: 'BLOCKED' };
  if (DETAIL_ALLOWED.has(action)) {
    // The rule accepted the session, but a security profile stopped something in it.
    if (/^block(ed)?$/i.test(val(row, 'utmaction'))) return { tone: 'warn', label: 'PARTLY BLOCKED' };
    return { tone: 'allowed', label: 'ALLOWED' };
  }
  if (action === 'ip-conn') return { tone: 'other', label: 'CONNECTION FAILED' };
  return { tone: 'other', label: (action || 'recorded').toUpperCase() };
}

function sentenceFor(row, logtype, verdict) {
  const when = formatWhen(row);
  const fw = val(row, 'devname') || val(row, 'devid');
  const lead = `${when ? `On ${when}, the` : 'The'} firewall${fw ? ` ${fw}` : ''}`;
  const src = endpoint(row, 'src') || 'an unknown device';
  const dst = endpoint(row, 'dst') || 'an unknown destination';
  const action = val(row, 'action');
  const actionNote = action ? ` (action: ${action})` : '';
  const { tone } = verdict;

  if (logtype === 'traffic') {
    const where = country(row, 'dst');
    const target = `${dst}${where && where !== 'private network' ? ` in ${where}` : ''}${usingClause(row)}`;
    if (tone === 'blocked') return `${lead} blocked ${src} from reaching ${target}.`;
    if (tone === 'warn') {
      return `${lead} let ${src} connect to ${target}, but a security filter blocked something on that connection.`;
    }
    if (tone === 'allowed') {
      const parts = [];
      const duration = formatDuration(num(row, 'duration'));
      const sent = formatBytes(num(row, 'sentbyte'));
      const rcvd = formatBytes(num(row, 'rcvdbyte'));
      if (duration) parts.push(`lasted ${duration}`);
      if (sent) parts.push(`sent ${sent}`);
      if (rcvd) parts.push(`received ${rcvd}`);
      const tail = parts.length > 1 ? `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}` : parts[0];
      return `${lead} allowed ${src} to reach ${target}.${tail ? ` The connection ${tail}.` : ''}`;
    }
    if (action.toLowerCase() === 'ip-conn') {
      return `${lead} recorded that ${src} tried to reach ${target}, but the connection never completed.`;
    }
    return `${lead} recorded a connection from ${src} to ${target}${actionNote}.`;
  }

  if (logtype === 'webfilter') {
    const site = val(row, 'hostname') || val(row, 'url') || dst;
    const category = val(row, 'catdesc') ? ` (${val(row, 'catdesc')} category)` : '';
    if (tone === 'blocked') return `${lead} blocked ${src} from visiting ${site}${category}.`;
    if (tone === 'allowed') return `${lead} allowed ${src} to visit ${site}${category}.`;
    return `${lead} recorded a visit by ${src} to ${site}${category}${actionNote}.`;
  }

  if (logtype === 'attack' || logtype === 'virus') {
    let what;
    if (logtype === 'attack') {
      const severity = val(row, 'severity').toLowerCase();
      const kind = severity ? `${/^[aeiou]/.test(severity) ? 'an' : 'a'} ${severity}-severity attack` : 'an attack';
      what = `${kind}${val(row, 'attack') ? ` "${val(row, 'attack')}"` : ''}`;
    } else {
      what = `a file containing ${val(row, 'virus') ? `the virus "${val(row, 'virus')}"` : 'a virus'}`;
    }
    const against = endpoint(row, 'dst') ? ` against ${dst}` : '';
    const parties = `from ${src}${against}`;
    if (tone === 'blocked') return `${lead} blocked ${what} ${parties}.`;
    if (tone === 'warn') return `${lead} detected but did not block ${what} ${parties}.`;
    return `${lead} recorded ${what} ${parties}${actionNote}.`;
  }

  if (logtype === 'app-ctrl') {
    const app = val(row, 'app') ? `the application ${val(row, 'app')}` : 'an application';
    if (tone === 'blocked') return `${lead} blocked ${src} from using ${app}.`;
    if (tone === 'allowed') return `${lead} allowed ${src} to use ${app}.`;
    return `${lead} recorded ${src} using ${app}${actionNote}.`;
  }

  if (logtype === 'event') {
    const what = (val(row, 'msg') || val(row, 'logdesc') || action || 'a system event').replace(/\.+$/, '');
    const user = val(row, 'user') ? ` (user ${val(row, 'user')})` : '';
    return `${lead} recorded: ${what}${user}.`;
  }

  return `${lead} recorded a ${logtype} entry for ${src}${actionNote}.`;
}

function ruleLabel(row) {
  const id = val(row, 'policyid');
  const name = val(row, 'policyname');
  if (name) return `rule "${name}"${id ? ` (#${id})` : ''}`;
  return id ? `rule #${id}` : '';
}

function reasonFor(row, tone) {
  if (val(row, 'policyid') === '0' && tone === 'blocked') {
    return 'No firewall rule allowed it (rule #0, the default block)';
  }
  const rule = ruleLabel(row);
  if (!rule) return '';
  if (tone === 'blocked') return `Blocked by ${rule}`;
  if (tone === 'allowed') return `Allowed by ${rule}`;
  return rule.charAt(0).toUpperCase() + rule.slice(1);
}

function dataMoved(row, tone) {
  const sent = num(row, 'sentbyte');
  const rcvd = num(row, 'rcvdbyte');
  if (tone === 'blocked' && sent === 0 && rcvd === 0) return 'None, it was stopped before anything was sent';
  return [sent !== null && `${formatBytes(sent)} sent`, rcvd !== null && `${formatBytes(rcvd)} received`]
    .filter(Boolean).join(', ');
}

function withPlace(row, side) {
  const who = endpoint(row, side);
  return who && [who, country(row, side)].filter(Boolean).join(', ');
}

function describeEntry(row, logtype) {
  const verdict = verdictFor(row, logtype);
  const app = val(row, 'app');
  const facts = [
    ['From', withPlace(row, 'src')],
    ['To', withPlace(row, 'dst')],
    ['Application', app && `${app}${val(row, 'appcat') ? ` (${val(row, 'appcat')})` : ''}`],
    ['Why', reasonFor(row, verdict.tone)],
    ['Data moved', dataMoved(row, verdict.tone)],
  ].filter(([, v]) => v);
  return { ...verdict, sentence: sentenceFor(row, logtype, verdict), facts };
}

function factList(pairs) {
  const shown = pairs.filter(([, v]) => v !== '' && v != null);
  if (!shown.length) return '<p class="detail-empty">No details recorded.</p>';
  return `<dl class="detail-facts">${shown.map(([k, v]) => `<dt>${detailEsc(k)}</dt><dd>${detailEsc(v)}</dd>`).join('')}</dl>`;
}

function partyFacts(row, side) {
  return factList([
    ['Name', val(row, `${side}name`) || val(row, side === 'src' ? 'srchost' : 'dsthost')],
    ['Address', val(row, `${side}ip`)],
    ['Port', val(row, `${side}port`)],
    ['Country', country(row, side)],
    ['City', val(row, `${side}city`)],
    ['Device type', side === 'src' ? val(row, 'devtype') : ''],
    ['Operating system', side === 'src' ? val(row, 'osname') : ''],
    ['User', side === 'src' ? val(row, 'user') : ''],
    ['Hardware (MAC) address', val(row, `${side}mac`)],
    ['Firewall network port', val(row, `${side}intf`)],
  ]);
}

function translation(row) {
  const kind = val(row, 'trandisp').toLowerCase();
  if (kind === 'snat') return 'The source address was translated';
  if (kind === 'dnat') return 'The destination address was translated';
  if (kind === 'snat+dnat') return 'Both addresses were translated';
  if (kind === 'noop') return 'None';
  return kind;
}

function detailTabHtml(tab, row, logtype) {
  if (tab === 'who') {
    return `<div class="detail-parties">
      <section><h4>Source (who started it)</h4>${partyFacts(row, 'src')}</section>
      <section><h4>Destination (where it went)</h4>${partyFacts(row, 'dst')}</section>
    </div>`;
  }
  if (tab === 'traffic') {
    const proto = val(row, 'proto');
    return factList([
      ['Duration', formatDuration(num(row, 'duration'))],
      ['Data sent', formatBytes(num(row, 'sentbyte'))],
      ['Data received', formatBytes(num(row, 'rcvdbyte'))],
      ['Packets sent', val(row, 'sentpkt')],
      ['Packets received', val(row, 'rcvdpkt')],
      ['Protocol', PROTOCOLS[proto] || proto],
      ['Service', val(row, 'service')],
      ['Address translation', translation(row)],
      ['Translated address', val(row, 'transip') || val(row, 'tranip')],
      ['Session ID', val(row, 'sessionid')],
    ]);
  }
  if (tab === 'rule') {
    const zero = val(row, 'policyid') === '0';
    return factList([
      ['Firewall', val(row, 'devname') || val(row, 'devid')],
      ['Virtual domain (VDOM)', val(row, 'vd')],
      ['Rule number', val(row, 'policyid')],
      ['Rule name', val(row, 'policyname') || (zero ? 'Default block (no rule allowed it)' : '')],
      ['Rule type', val(row, 'policytype')],
      ['Action', val(row, 'action')],
      ['Security filter action', val(row, 'utmaction')],
      ['Severity level', val(row, 'level')],
      ['Message', val(row, 'msg')],
    ]);
  }
  if (tab === 'all') {
    const rows = Object.keys(row).sort().map((f) => {
      const v = row[f] == null ? '' : typeof row[f] === 'object' ? JSON.stringify(row[f]) : row[f];
      const label = Object.prototype.hasOwnProperty.call(FIELD_LABELS, f) ? FIELD_LABELS[f] : '';
      return `<tr><td>${detailEsc(label)}</td><td><code>${detailEsc(f)}</code></td><td>${detailEsc(v)}</td></tr>`;
    }).join('');
    return `<table class="data-table detail-all"><thead><tr><th>Meaning</th><th>Field</th><th>Value</th></tr></thead><tbody>${rows}</tbody></table>`;
  }
  const d = describeEntry(row, logtype);
  return `<span class="detail-badge detail-${d.tone}">${detailEsc(d.label)}</span>
    <p class="detail-sentence">${detailEsc(d.sentence)}</p>
    ${d.facts.length ? factList(d.facts) : ''}`;
}

// ── The pop-up (markup in log_search.html) ──────────────────────────────

let detailState = null; // {rows, index, logtype, tab, onClose} while open

function renderLogDetail() {
  const { rows, index, logtype, tab } = detailState;
  document.getElementById('detailTitle').textContent = `Log entry ${index + 1} of ${rows.length}`;
  document.getElementById('detailPrev').disabled = index <= 0;
  document.getElementById('detailNext').disabled = index >= rows.length - 1;
  document.querySelectorAll('.detail-tab').forEach((b) => {
    const active = b.dataset.tab === tab;
    b.classList.toggle('active', active);
    b.setAttribute('aria-selected', String(active));
  });
  document.getElementById('detailBody').innerHTML = detailTabHtml(tab, rows[index], logtype);
}

function openLogDetail(rows, index, logtype, onClose) {
  if (!rows[index]) return;
  detailState = { rows, index, logtype, tab: 'summary', onClose };
  renderLogDetail();
  document.getElementById('logDetail').classList.remove('hidden');
  document.body.style.overflow = 'hidden';
  document.getElementById('detailDialog').focus();
}

function closeLogDetail() {
  if (!detailState) return;
  const { index, onClose } = detailState;
  detailState = null;
  document.getElementById('logDetail').classList.add('hidden');
  document.body.style.overflow = '';
  if (onClose) onClose(index);
}

function stepLogDetail(delta) {
  if (!detailState) return;
  const next = detailState.index + delta;
  if (next < 0 || next >= detailState.rows.length) return;
  detailState.index = next;
  renderLogDetail();
}

function showLogDetailTab(tab) {
  if (!detailState) return;
  detailState.tab = tab;
  renderLogDetail();
}

function wireLogDetail() {
  const overlay = document.getElementById('logDetail');
  overlay.addEventListener('click', (e) => { if (e.target === overlay) closeLogDetail(); });
  document.getElementById('detailClose').addEventListener('click', closeLogDetail);
  document.getElementById('detailPrev').addEventListener('click', () => stepLogDetail(-1));
  document.getElementById('detailNext').addEventListener('click', () => stepLogDetail(1));
  document.querySelectorAll('.detail-tab').forEach((b) => {
    b.addEventListener('click', () => showLogDetailTab(b.dataset.tab));
  });
  document.addEventListener('keydown', (e) => {
    if (!detailState || e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.key === 'Escape') closeLogDetail();
    else if (e.key === 'ArrowLeft') stepLogDetail(-1);
    else if (e.key === 'ArrowRight') stepLogDetail(1);
    else return;
    e.preventDefault();
  });
}
