#!/usr/bin/env python3
"""Headroom gateway: HTTP API + dashboard, WinDivert enforcement, tkinter window.
Run as Administrator on Windows:  pip install pydivert ; python headroom_gateway.py [--headless]
Build: pyinstaller --onefile --uac-admin headroom_gateway.py   (keep index.html next to the exe)
"""
import os, sys, re, json, time, struct, socket, sqlite3, hashlib, hmac, secrets, threading, subprocess, argparse
from collections import OrderedDict
from datetime import datetime
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
try:
    import pydivert
except ImportError:
    pydivert = None

PORT = 8765
PREFIX = os.environ.get('HR_PREFIX', '192.168.137.')
BASE = os.path.dirname(sys.executable if getattr(sys, 'frozen', False) else os.path.abspath(__file__))
UNAVAIL = 'unavailable: needs Windows + pydivert + Administrator'
KEYS = ('devices', 'traffic_rules', 'schedules', 'profiles')
TTL = 12 * 3600
ALIAS = {
    'microsoft teams': ['teams.microsoft.com', 'teams.live.com', 'skype.com'],
    'windows update': ['windowsupdate.com', 'update.microsoft.com', 'delivery.mp.microsoft.com'],
    'youtube': ['youtube.com', 'googlevideo.com', 'ytimg.com', 'youtu.be'],
    'zoom': ['zoom.us', 'zoom.com', 'zoomgov.com'],
    'netflix': ['netflix.com', 'nflxvideo.net', 'nflximg.net'],
    'tiktok': ['tiktok.com', 'tiktokcdn.com', 'byteoversea.com'],
}

# ---------------------------------------------------------------- storage
DB = sqlite3.connect(os.path.join(BASE, 'headroom.db'), check_same_thread=False)
DBL = threading.RLock()
with DB:
    DB.executescript('create table if not exists users(name text primary key, salt blob, hash blob, role text, status text);'
                     'create table if not exists kv(k text primary key, v text)')

def sql(q, a=()):
    with DBL, DB:
        return DB.execute(q, a).fetchall()

def pbkdf2(pw, salt):
    return hashlib.pbkdf2_hmac('sha256', pw.encode(), salt, 200_000)

SESS, FAILS = {}, {}   # token -> (name, expiry); ip -> [timestamps]

# ---------------------------------------------------------------- policy
def num(x):
    try:
        return max(0.0, float(x))
    except (TypeError, ValueError):
        return 0.0

def norm_target(t):
    t = re.sub(r'^https?://', '', str(t).strip().lower()).split('/')[0]
    return t[4:] if t.startswith('www.') else t

def parse_days(s):
    s = str(s).lower()
    if 'every' in s or 'daily' in s: return set(range(7))
    if 'weekend' in s: return {5, 6}
    if re.search(r'mon\s*[–-]\s*fri', s): return set(range(5))
    names = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun']
    return {i for i, n in enumerate(names) if n in s}

def sched_on(name, sch, t=None):
    if not name or name == 'Always': return True
    s = sch.get(name)
    if not s or not s.get('enabled'): return False
    t = t or datetime.now()
    if t.weekday() not in s['days']: return False
    hm = t.strftime('%H:%M')
    a, b = s['start'], s['end']
    return a <= hm < b if a <= b else (hm >= a or hm < b)   # overnight windows wrap past midnight

def compile_policy(p):
    devs = {d['ip']: d for d in p['devices'] if isinstance(d, dict) and d.get('ip')}
    sch = {}
    for s in p['schedules']:
        if isinstance(s, dict) and s.get('name'):
            sch[s['name']] = {'enabled': bool(s.get('enabled')), 'days': parse_days(s.get('days', '')),
                              'start': str(s.get('start', '00:00')), 'end': str(s.get('end', '23:59'))}
    rules = []
    for r in p['traffic_rules']:
        if not isinstance(r, dict) or not r.get('enabled') or not r.get('target'): continue
        t = norm_target(r['target'])
        rules.append({'id': r.get('id'), 'targets': ALIAS.get(t, [t]), 'scope': str(r.get('scope', 'All devices')),
                      'device': r.get('device', ''), 'action': r.get('action'), 'limit': num(r.get('limit')),
                      'priority': r.get('priority', 'Normal'), 'schedule': r.get('schedule', 'Always')})
    return {'devs': devs, 'sch': sch, 'rules': rules}

def load_pol():
    row = sql("select v from kv where k='pol'")
    p = json.loads(row[0][0]) if row else {}
    return {k: p.get(k, []) for k in KEYS}

POL = load_pol()
CP = compile_policy(POL)
MATCH = {}     # (ip, domain) -> (expiry, matches)

# ---------------------------------------------------------------- engine
class Bucket:
    def __init__(self, mbps):
        self.mbps, self.rate = mbps, mbps * 125000.0
        self.cap = max(3000.0, self.rate)          # 1 s of tokens, min 3000 bytes
        self.tok, self.t = self.cap, time.monotonic()
    def level(self, now):
        self.tok = min(self.cap, self.tok + (now - self.t) * self.rate)
        self.t = now
        return self.tok

BK = {}
def bucket(key, mbps):
    b = BK.get(key)
    if not b or b.mbps != mbps:
        b = BK[key] = Bucket(mbps)
    return b

class LRU(OrderedDict):
    def put(self, k, v, n=20000):
        self[k] = v
        self.move_to_end(k)
        while len(self) > n: self.popitem(last=False)   # evict oldest, never wipe everything

FLOWS, BLOCKED = LRU(), LRU()
STATS = {}   # ip -> dict
CNT = {'shaped': 0, 'errors': 0}
ENF = UNAVAIL
DISC = {}    # ip -> {mac, seen, name}
RATE = {'tot': (0.0, 0.0)}
POLL = {'n': 0, 't': None}

def stat(ip):
    return STATS.setdefault(ip, {'down': 0, 'up': 0, 'pd': 0, 'pu': 0, 'seen': 0, 'rd': 0.0, 'ru': 0.0})

def sni(b):
    """Parse a TLS ClientHello -> (server_name or None, ech_flag); None if it is not a ClientHello."""
    hello = False
    try:
        if b[0] != 0x16 or b[1] != 3 or b[5] != 1: return None
        hello = True
        i = 43                                  # record hdr 5 + handshake hdr 4 + version 2 + random 32
        i += 1 + b[i]                           # session id
        i += 2 + struct.unpack('!H', b[i:i + 2])[0]   # cipher suites
        i += 1 + b[i]                           # compression
        end = i + 2 + struct.unpack('!H', b[i:i + 2])[0]
        i += 2
        name, ech = None, False
        while i + 4 <= end:
            t, l = struct.unpack('!HH', b[i:i + 4]); i += 4
            if t == 0:
                n = struct.unpack('!H', b[i + 3:i + 5])[0]
                name = b[i + 5:i + 5 + n].decode('ascii').lower()
            elif t in (0xfe0d, 0xffce):          # encrypted_client_hello / old ESNI
                ech = True
            i += l
        return name, ech
    except Exception:
        return (None, False) if hello else None

DOH_IPS = {'1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '149.112.112.112', '208.67.222.222',
           '208.67.220.220', '94.140.14.14', '94.140.15.15', '185.228.168.9'}
DOH_NAMES = ('dns.google', 'cloudflare-dns.com', 'dns.quad9.net', 'doh.opendns.com', 'dns.nextdns.io',
             'dns.adguard.com', 'dns.adguard-dns.com', 'doh.dns.sb')
BYPASS, BYP_SEEN = {}, LRU()      # ip -> {label: [flows, last_seen]}
TLS_NAMES, TLS_NAMES_LOCK = LRU(), threading.Lock()

def note(ip, label, remote):
    """Count each (device, kind, remote) flow once."""
    k = (ip, label, remote)
    e = BYPASS.setdefault(ip, {}).setdefault(label, [0, 0])
    if k not in BYP_SEEN: e[0] += 1
    BYP_SEEN.put(k, 1); e[1] = time.time()

def note_tls_name(ip, name):
    with TLS_NAMES_LOCK:
        TLS_NAMES.put((ip, name), time.time(), n=5000)

def classify(proto, dport, rip, b):
    """Name traffic whose site name the rules cannot see (None = ordinary)."""
    if proto == 'esp': return 'IPsec VPN (ESP)'
    if proto == 'gre': return 'PPTP/GRE VPN'
    if proto == 'udp':
        if dport in (500, 4500): return 'IPsec VPN (IKE)'
        if dport == 1701: return 'L2TP VPN'
        if len(b) == 148 and b[0] == 1 and b[1:4] == b'\0\0\0': return 'WireGuard VPN'
        if dport == 1194 or (len(b) == 14 and b[0] == 0x38): return 'OpenVPN'
        if dport == 443 and len(b) >= 5 and b[0] & 0x80 and b[1:5] in (b'\0\0\0\1', b'\xff\0\0\x1d', b'\x6b\x33\x43\xcf'):
            return 'QUIC / HTTP3'
        if dport == 443 and rip in DOH_IPS: return 'DNS-over-HTTPS'
    elif proto == 'tcp':
        if dport == 853: return 'DNS-over-TLS'
        if dport == 1723: return 'PPTP VPN'
        if dport in (9001, 9030): return 'Tor'
        if dport == 1194 or (len(b) > 3 and b[2] == 0x38 and int.from_bytes(b[:2], 'big') == len(b) - 2): return 'OpenVPN'
        if dport == 443 and rip in DOH_IPS: return 'DNS-over-HTTPS'
    return None

def scope_ok(r, d):
    s = r['scope']
    if s.startswith('All'): return True
    if s.startswith('Selected'): return r['device'] == d['ip']
    if s.startswith('Guest'): return d.get('profile') == 'Guest'
    if s.startswith('Work'): return d.get('profile') == 'Work'
    return False

def matches(d, dom, now):
    k = (d['ip'], dom)
    c = MATCH.get(k)
    if c and c[0] > now: return c[1]
    t = datetime.now()
    m = [r for r in CP['rules'] if scope_ok(r, d) and sched_on(r['schedule'], CP['sch'], t)
         and any(dom == x or dom.endswith('.' + x) for x in r['targets'])]
    MATCH[k] = (now + 30, m)
    if len(MATCH) > 20000: MATCH.clear()
    return m

def verdict(src, dst, proto, sport, dport, payload, size, now=None):
    """True = pass, False = drop. Order: block, device cap, app/site caps; priority never bypasses a cap."""
    now = now or time.monotonic()
    if src.startswith(PREFIX): ip, up, cport, rip = src, True, sport, dst
    elif dst.startswith(PREFIX): ip, up, cport, rip = dst, False, dport, src
    else: return True
    s = stat(ip); s['seen'] = time.time()
    key = (ip, cport, rip)
    lab = classify(proto, dport, rip, payload) if up else None
    h = sni(payload) if up and proto == 'tcp' and payload[:2] == b'\x16\x03' else None
    if h:
        dom = h[0]
        if dom: FLOWS.put(key, dom)
        if dom and not h[1]: note_tls_name(ip, dom)
        lab = ('Encrypted ClientHello (ECH)' if h[1] else 'DNS-over-HTTPS' if dom and dom.endswith(DOH_NAMES)
               else None if dom else 'TLS without a readable name')
    else:
        dom = FLOWS.get(key)
    if lab: note(ip, lab, rip)             # detected for every device, managed or not
    d = CP['devs'].get(ip)
    managed = bool(d and d.get('enabled'))
    if not d: d = {'ip': ip}
    def ok():
        s['up' if up else 'down'] += size
        return True
    if managed and d.get('blocked'):
        BLOCKED.put(key, 1); return False
    ms = matches(d, dom, now) if dom else []
    if any(r['action'] == 'Block' for r in ms):
        BLOCKED.put(key, 1); return False
    # gather every bucket this packet needs, check them all, then consume (no half-spent tokens on a drop)
    need = []
    lim = num(d.get('up' if up else 'down')) if managed else 0
    prios = {r['priority'] for r in ms if r['action'] == 'Priority'}
    low = 'Low' in prios and 'High' not in prios
    if lim > 0:
        b = bucket(('dev', ip, up), lim)
        need.append((b, size + (b.cap * .5 if low else 0), size))   # Low priority yields half the device headroom
    for r in ms:
        if r['action'] == 'Speed cap' and r['limit'] > 0:
            need.append((bucket((r['id'], ip, up), r['limit']), size, size))
    if any(b.level(now) < want for b, want, _ in need):
        CNT['shaped'] += 1; return False
    for b, _, take in need: b.tok -= take
    return ok()

def engine():
    global ENF
    if os.name != 'nt' or pydivert is None:
        return
    try:
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin(): return
        with pydivert.WinDivert('ip and (tcp or udp or ip.Protocol == 50 or ip.Protocol == 47)', layer=pydivert.Layer.NETWORK_FORWARD) as w:
            ENF = 'active'
            for p in w:
                try:
                    ok = verdict(p.src_addr, p.dst_addr, {6: 'tcp', 17: 'udp', 50: 'esp', 47: 'gre'}.get(p.protocol[0], '?'),
                                 p.src_port, p.dst_port, bytes(p.payload or b''), len(p.raw))
                except Exception:
                    CNT['errors'] += 1; ok = True      # fail open: a bug must not cut everyone's internet
                if ok: w.send(p)
    except Exception as e:
        ENF = 'error: %s' % e

def rates():
    last = {}
    while True:
        time.sleep(1)
        td = tu = 0.0
        for ip, s in list(STATS.items()):
            a, b = last.get(ip, (s['down'], s['up']))
            s['rd'], s['ru'] = (s['down'] - a) * 8 / 1e6, (s['up'] - b) * 8 / 1e6
            last[ip] = (s['down'], s['up']); td += s['rd']; tu += s['ru']
        RATE['tot'] = (td, tu)

def arp_neighbors(output):
    entries = re.findall(r'(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(?:dynamic|static)\b', output, re.I)
    return [(ip, mac.lower()) for ip, mac in entries
            if ip.startswith(PREFIX) and not ip.endswith('.1') and mac.lower() != 'ff-ff-ff-ff-ff-ff']

def discover():
    def host(ip):
        try: DISC[ip]['name'] = socket.gethostbyaddr(ip)[0].split('.')[0]
        except Exception: DISC[ip]['name'] = ''
    while True:
        try:
            out = subprocess.run(['arp', '-a'], capture_output=True, text=True, timeout=10).stdout
            for ip, mac in arp_neighbors(out):
                new = ip not in DISC
                DISC.setdefault(ip, {'mac': '', 'name': None})
                DISC[ip].update(mac=mac, seen=time.time())
                if new: threading.Thread(target=host, args=(ip,), daemon=True).start()
        except Exception:
            pass
        time.sleep(5)

def snapshot(count=False):
    if count: POLL['n'] += 1; POLL['t'] = time.time()
    now = time.time(); ips = set(CP['devs']) | set(DISC); devs = []
    with TLS_NAMES_LOCK:
        names_by_ip = {}
        for (ip, name), seen in TLS_NAMES.items():
            names_by_ip.setdefault(ip, []).append({'name': name, 'last_seen': seen})
    for ip in sorted(ips, key=lambda x: tuple(int(p) for p in x.split('.'))):
        d, c, s = CP['devs'].get(ip), DISC.get(ip, {}), stat(ip)
        seen = max(s['seen'], c.get('seen', 0))
        devs.append({'ip': ip, 'mac': (d or {}).get('mac') or c.get('mac', ''), 'name': (d or {}).get('name') or c.get('name') or ip,
                     'online': now - seen < 60, 'down_mbps': round(s['rd'], 2), 'up_mbps': round(s['ru'], 2),
                     'cap_down': num((d or {}).get('down')), 'cap_up': num((d or {}).get('up')),
                     'blocked': bool(d and d.get('blocked')), 'managed': bool(d and d.get('enabled')),
                     'bytes_down': s['down'], 'bytes_up': s['up'],
                     'tls_names': sorted(names_by_ip.get(ip, []), key=lambda x: -x['last_seen'])[:100],
                     'bypass': sorted(({'type': k, 'flows': v[0], 'last': v[1]} for k, v in BYPASS.get(ip, {}).items()), key=lambda x: -x['last'])})
    return {'timestamp': now, 'seq': POLL['n'], 'enforcement_state': ENF, 'download_mbps': round(RATE['tot'][0], 2),
            'upload_mbps': round(RATE['tot'][1], 2), 'shaped_packets': CNT['shaped'], 'blocked_flows': len(BLOCKED), 'devices': devs}

# ---------------------------------------------------------------- HTTP
def user_of(h):
    a = h.headers.get('Authorization', '')
    s = SESS.get(a[7:]) if a.startswith('Bearer ') else None
    if not s or s[1] < time.time(): return None
    r = sql('select name, role, status from users where name=?', (s[0],))
    return {'name': r[0][0], 'role': r[0][1], 'status': r[0][2]} if r and r[0][2] == 'approved' else None

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, code, obj, ctype='application/json'):
        b = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(code)
        for k, v in (('Content-Type', ctype), ('Content-Length', len(b)), ('Access-Control-Allow-Origin', '*'),
                     ('Access-Control-Allow-Headers', 'Authorization, Content-Type'),
                     ('Access-Control-Allow-Methods', 'GET, POST, PUT, OPTIONS')):
            self.send_header(k, str(v))
        self.end_headers(); self.wfile.write(b)
    def body(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n > 1_000_000: raise ValueError('Request too large')
        return json.loads(self.rfile.read(n) or b'{}')
    def do_OPTIONS(self): self.out(204, b'')
    def do_GET(self): self.route('GET')
    def do_POST(self): self.route('POST')
    def do_PUT(self): self.route('PUT')
    def route(self, m):
        try:
            path = self.path.split('?')[0]
            if m == 'GET' and path in ('/', '/index.html'):
                with open(os.path.join(BASE, 'index.html'), 'rb') as f: return self.out(200, f.read(), 'text/html; charset=utf-8')
            if not path.startswith('/api/v1/'): return self.out(404, {'error': 'Not found'})
            self.api(m, path[7:])
        except Exception as e:
            self.out(400, {'error': str(e)})
    def api(self, m, p):
        global POL, CP
        ip = self.client_address[0]
        if p == '/health' and m == 'GET': return self.out(200, {'status': 'ok', 'enforcement_state': ENF})
        if p in ('/auth/signup', '/auth/login') and m == 'POST':
            now = time.time(); FAILS[ip] = [t for t in FAILS.get(ip, []) if now - t < 60]
            if len(FAILS[ip]) >= 8: return self.out(429, {'error': 'Too many attempts. Wait a minute.'})
            b = self.body(); n, pw = str(b.get('username', '')), str(b.get('password', ''))
            if p.endswith('signup'):
                if not re.fullmatch(r'\w{4,20}', n): return self.out(400, {'error': 'Username must be 4–20 letters, digits or _'})
                if len(pw) < 8 or not re.search(r'[A-Za-z]', pw) or not re.search(r'\d', pw): return self.out(400, {'error': 'Password needs 8+ characters with a letter and a digit'})
                with DBL:
                    first = not sql('select 1 from users limit 1')
                    if first and ip not in ('127.0.0.1', '::1'): return self.out(403, {'error': 'Create the first (admin) account on the gateway PC itself'})
                    if sql('select 1 from users where name=?', (n,)): return self.out(400, {'error': 'Username taken'})
                    salt = secrets.token_bytes(16)
                    sql('insert into users values(?,?,?,?,?)', (n, salt, pbkdf2(pw, salt), 'admin' if first else 'viewer', 'approved' if first else 'pending'))
                return self.out(200, {'message': 'Admin account created. Sign in.' if first else 'Request sent. Waiting for admin approval.'})
            r = sql('select salt, hash, role, status from users where name=?', (n,))
            good = bool(r) and hmac.compare_digest(pbkdf2(pw, r[0][0]), r[0][1])
            if not good: FAILS[ip].append(now); return self.out(401, {'error': 'Wrong username or password'})
            if r[0][3] != 'approved': return self.out(403, {'error': 'Your account is awaiting admin approval'})
            tok = secrets.token_urlsafe(32); SESS[tok] = (n, now + TTL)
            return self.out(200, {'token': tok, 'user': {'name': n, 'role': r[0][2]}})
        u = user_of(self)
        if not u: return self.out(401, {'error': 'Not signed in'})
        adm = u['role'] == 'admin'
        if p == '/me': return self.out(200, {'user': u})
        if p == '/policies' and m == 'GET': return self.out(200, POL)
        if p == '/devices': return self.out(200, {'devices': snapshot()['devices']})
        if p == '/telemetry': return self.out(200, snapshot(True))
        if not adm: return self.out(403, {'error': 'Admin only'})
        if p == '/policies' and m == 'PUT':
            b = self.body()
            if not all(isinstance(b.get(k), list) and all(isinstance(x, dict) for x in b[k]) for k in KEYS): return self.out(400, {'error': 'devices, traffic_rules, schedules and profiles must be lists of objects'})
            new = {k: b[k] for k in KEYS}; cp = compile_policy(new)
            sql("insert or replace into kv values('pol',?)", (json.dumps(new),))
            POL, CP = new, cp; MATCH.clear()
            return self.out(200, {'ok': True})
        if p == '/test/enforcement' and m == 'POST':
            return self.out(200, {'enforcement_state': ENF, 'pydivert': pydivert is not None, 'client_prefix': PREFIX})
        if p == '/users' and m == 'GET':
            return self.out(200, {'users': [{'name': a, 'role': b, 'status': c} for a, b, c in sql('select name, role, status from users order by name')]})
        mm = re.fullmatch(r'/users/(\w+)/(approve|reject|role)', p)
        if mm and m == 'POST':
            n, a = mm.groups()
            if n == u['name']: return self.out(400, {'error': 'You cannot change your own account'})
            if not sql('select 1 from users where name=?', (n,)): return self.out(404, {'error': 'No such user'})
            if a == 'approve': sql("update users set status='approved' where name=?", (n,))
            elif a == 'reject': sql('delete from users where name=?', (n,))
            else:
                role = self.body().get('role')
                if role not in ('admin', 'viewer'): return self.out(400, {'error': 'Role must be admin or viewer'})
                sql('update users set role=? where name=?', (role, n))
            for t in [t for t, s in SESS.items() if s[0] == n]: del SESS[t]     # end their sessions
            return self.out(200, {'ok': True})
        self.out(404, {'error': 'Not found'})

# ---------------------------------------------------------------- tkinter
def window(addr):
    import tkinter as tk
    from tkinter import ttk
    root = tk.Tk(); root.title('Headroom Gateway'); root.geometry('980x430')
    top, foot = tk.StringVar(), tk.StringVar()
    ttk.Label(root, textvariable=top, font=('Segoe UI', 10, 'bold')).pack(anchor='w', padx=10, pady=8)
    cols = ['Device', 'IP', 'MAC', 'Cap ↓', 'Cap ↑', 'Now ↓ Mbps', 'Now ↑ Mbps', 'State']
    tv = ttk.Treeview(root, columns=cols, show='headings')
    for c in cols: tv.heading(c, text=c); tv.column(c, width=150 if c in ('Device', 'MAC') else 100)
    tv.pack(fill='both', expand=True, padx=10)
    ttk.Label(root, textvariable=foot).pack(anchor='w', padx=10, pady=6)
    def tick():
        s = snapshot()
        pend = sql("select count(*) from users where status='pending'")[0][0]
        top.set('Enforcement: %s   ↓ %.2f Mbps   ↑ %.2f Mbps   Shaped: %d   Blocked: %d   Pending approvals: %d'
                % (s['enforcement_state'], s['download_mbps'], s['upload_mbps'], s['shaped_packets'], s['blocked_flows'], pend))
        tv.delete(*tv.get_children())
        for d in s['devices']:
            state = ('Blocked' if d['blocked'] else 'Managed' if d['managed'] else 'Unmanaged') + ('' if d['online'] else ' · offline')
            tv.insert('', 'end', values=(d['name'], d['ip'], d['mac'], d['cap_down'] or '∞', d['cap_up'] or '∞', d['down_mbps'], d['up_mbps'], state))
        ago = 'never' if not POLL['t'] else '%ds ago' % (time.time() - POLL['t'])
        foot.set('Dashboard last polled: %s (poll #%d)   Open %s' % (ago, POLL['n'], addr))
        root.after(1000, tick)
    tick(); root.mainloop()

def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--headless', action='store_true'); a = ap.parse_args()
    for f in (engine, rates, discover): threading.Thread(target=f, daemon=True).start()
    srv = ThreadingHTTPServer(('0.0.0.0', PORT), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try: ips = socket.gethostbyname_ex(socket.gethostname())[2]
    except Exception: ips = []
    addr = ' or '.join(sorted({'http://%s:%d' % (i, PORT) for i in [PREFIX + '1'] + ips})) or 'http://localhost:%d' % PORT
    print('Headroom running:', addr)
    if a.headless:
        while True: time.sleep(3600)
    window(addr)

if __name__ == '__main__':
    main()
