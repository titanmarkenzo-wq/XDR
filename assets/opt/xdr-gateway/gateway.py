#!/usr/bin/env python3
"""LuckyOne Evidence Gateway (VM side).

Ek hi port (default 8088) par:
  - level >= MIN_LEVEL alerts ki queue
  - har alert ka pre-built evidence package (Wazuh + Suricata + Zeek + endpoint + enrichment)
  - read-only follow-up search
  - LLM ka verdict wapas lena, validate karna aur store karna
Wazuh Indexer ke credentials sirf is VM mein rehte hain.
"""
import os, json, time, sqlite3, threading, hmac, ipaddress
from typing import Any, List
import requests
from fastapi import FastAPI, Header, HTTPException, Depends, Request
from pydantic import BaseModel

# ---------------------------------------------------------------- config
OS_URL = os.getenv('OS_URL', 'https://127.0.0.1:9200')
OS_USER = os.getenv('OS_USER', 'gateway')
OS_PASS = os.getenv('OS_PASS', '')
_v = os.getenv('OS_VERIFY', 'false')
OS_VERIFY = (_v.lower() == 'true') if _v.lower() in ('true', 'false') else _v   # ya CA file ka path
if OS_VERIFY is False:
    import urllib3
    urllib3.disable_warnings()
TOKEN = os.getenv('GATEWAY_TOKEN', '')
MIN_LEVEL = int(os.getenv('MIN_LEVEL', '10'))           # "level above 10"
BACKFILL_HOURS = int(os.getenv('BACKFILL_HOURS', '24'))
POLL_SECONDS = int(os.getenv('POLL_SECONDS', '30'))
CLAIM_TIMEOUT = int(os.getenv('CLAIM_TIMEOUT_MIN', '30')) * 60
WINDOW_MIN = int(os.getenv('WINDOW_MIN', '15'))
MAX_BUNDLE_CHARS = int(os.getenv('MAX_BUNDLE_CHARS', '24000'))
IDX_ALERTS = os.getenv('IDX_ALERTS', 'wazuh-alerts-*')
IDX_ARCHIVES = os.getenv('IDX_ARCHIVES', 'wazuh-archives-*')
IDX_SURICATA = os.getenv('IDX_SURICATA', IDX_ALERTS)
IDX_ZEEK = os.getenv('IDX_ZEEK', IDX_ARCHIVES)
IDX_ENDPOINT = os.getenv('IDX_ENDPOINT', IDX_ARCHIVES)

# --- Phase 6: extra evidence source configs (values live in the gateway env) ---
BRIDGE_URL = os.getenv('BRIDGE_URL', 'http://127.0.0.1:8899').rstrip('/')
WAZUH_API_URL = os.getenv('WAZUH_API_URL', 'https://127.0.0.1:55000').rstrip('/')
WAZUH_API_USER = os.getenv('WAZUH_API_USER', '')
WAZUH_API_PASS = os.getenv('WAZUH_API_PASS', '')
IRIS_API_URL = os.getenv('IRIS_API_URL', '').rstrip('/')
IRIS_API_TOKEN = os.getenv('IRIS_API_TOKEN', '')
MISP_API_URL = os.getenv('MISP_API_URL', '').rstrip('/')
MISP_API_TOKEN = os.getenv('MISP_API_TOKEN', '')
ARKIME_API_URL = os.getenv('ARKIME_API_URL', '').rstrip('/')
ARKIME_USER = os.getenv('ARKIME_USER', '')
ARKIME_PASS = os.getenv('ARKIME_PASS', '')
BASE = os.getenv('GATEWAY_HOME', '/opt/xdr-gateway')
DB_PATH = os.getenv('GATEWAY_DB', BASE + '/gateway.db')
ASSETS_FILE = os.getenv('ASSETS_FILE', BASE + '/assets.json')
ALLOW_FILE = os.getenv('ALLOWLIST_FILE', BASE + '/allowlist.json')
IOC_FILE = os.getenv('IOC_FILE', BASE + '/ioc.txt')

VERDICTS = ['true_positive', 'suspicious', 'benign', 'needs_more_data']

# ---------------------------------------------------------------- db
os.makedirs(os.path.dirname(DB_PATH) or '.', exist_ok=True)
_lock = threading.Lock()
db = sqlite3.connect(DB_PATH, check_same_thread=False)
db.row_factory = sqlite3.Row
db.executescript('''
CREATE TABLE IF NOT EXISTS queue (alert_id TEXT PRIMARY KEY, level INTEGER, rule_id TEXT, agent TEXT,
  alert_ts TEXT, status TEXT, claimed_at REAL, created_at REAL);
CREATE TABLE IF NOT EXISTS evidence (alert_id TEXT PRIMARY KEY, package TEXT, built_at REAL);
CREATE TABLE IF NOT EXISTS verdicts (alert_id TEXT PRIMARY KEY, verdict TEXT, confidence REAL, body TEXT,
  notes TEXT, created_at REAL, analyst_verdict TEXT, analyst_note TEXT);
CREATE TABLE IF NOT EXISTS state (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS audit (ts REAL, action TEXT, detail TEXT);
''')
db.commit()


def q(sql, args=()):
    with _lock:
        return db.execute(sql, args).fetchall()


def ex(sql, args=()):
    with _lock:
        db.execute(sql, args)
        db.commit()


def get_state(k, default=None):
    r = q('SELECT v FROM state WHERE k=?', (k,))
    return r[0]['v'] if r else default


def set_state(k, v):
    ex('INSERT OR REPLACE INTO state(k, v) VALUES(?, ?)', (k, v))


# ---------------------------------------------------------------- helpers


def g(d, path, default=None):
    cur = d
    for p in path.split('.'):
        if not isinstance(cur, dict) or p not in cur:
            return default
        cur = cur[p]
    return cur


def trunc(s, n):
    s = '' if s is None else str(s)
    return s if len(s) <= n else s[:n] + '...[trimmed]'


def load_json(path, default):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return default


def load_ioc():
    try:
        with open(IOC_FILE, encoding='utf-8') as f:
            return {l.strip().lower() for l in f if l.strip() and not l.startswith('#')}
    except Exception:
        return set()


class Refs:
    def __init__(self, start=None):
        self.n = dict(start or {})

    def next(self, p):
        self.n[p] = self.n.get(p, 0) + 1
        return '%s%d' % (p, self.n[p])


def os_search(index, body):
    r = requests.post(OS_URL + '/' + index + '/_search', json=body, auth=(OS_USER, OS_PASS),
                      verify=OS_VERIFY, timeout=30,
                      params={'ignore_unavailable': 'true', 'allow_no_indices': 'true'})
    r.raise_for_status()
    return r.json()


def tfilter(center, minutes):
    return {'range': {'@timestamp': {'gte': '%s||-%dm' % (center, minutes), 'lte': '%s||+%dm' % (center, minutes)}}}


_alive_cache = {}


def alive(index, field):
    """Kya ye log source pichle 24h mein ingest ho raha hai? (source_unavailable vs nothing_found)"""
    key = (index, field)
    hit = _alive_cache.get(key)
    if hit and time.time() - hit[0] < 300:
        return hit[1]
    r = os_search(index, {'size': 0, 'track_total_hits': 1, 'terminate_after': 1,
                          'query': {'bool': {'filter': [{'exists': {'field': field}},
                                                        {'range': {'@timestamp': {'gte': 'now-24h'}}}]}}})
    ok = r['hits']['total']['value'] > 0
    _alive_cache[key] = (time.time(), ok)
    return ok


def fetch_alert(alert_id):
    r = os_search(IDX_ALERTS, {'size': 1, 'query': {'ids': {'values': [alert_id]}}})
    hits = r['hits']['hits']
    return hits[0] if hits else None


# ---------------------------------------------------------------- evidence sections
def core_of(doc):
    s = doc['_source']
    d = s.get('data') or {}
    win = g(d, 'win.eventdata') or {}
    proc = None
    if win.get('image'):
        proc = {'image': win.get('image'), 'command_line': trunc(win.get('commandLine'), 600),
                'parent_image': win.get('parentImage'),
                'parent_command_line': trunc(win.get('parentCommandLine'), 300),
                'hashes': win.get('hashes')}
    return {

         'ref': 'ALERT', 'alert_id': doc['_id'], 'time': s.get('@timestamp'),
         'rule': {'id': g(s, 'rule.id'), 'level': g(s, 'rule.level'), 'description': g(s, 'rule.description'),
                  'groups': g(s, 'rule.groups') or [], 'mitre_id': g(s, 'rule.mitre.id') or [],
                  'mitre_tactic': g(s, 'rule.mitre.tactic') or []},
         'agent': {'id': g(s, 'agent.id'), 'name': g(s, 'agent.name'), 'ip': g(s, 'agent.ip')},
         'user': d.get('srcuser') or d.get('dstuser') or win.get('user') or win.get('targetUserName'),
         'src_ip': d.get('srcip') or d.get('src_ip') or win.get('sourceIp') or win.get('ipAddress'),
         'dst_ip': d.get('dstip') or d.get('dest_ip') or win.get('destinationIp'),
         'src_port': d.get('srcport') or d.get('src_port'),
         'dst_port': d.get('dstport') or d.get('dest_port'),
         'process': proc,
         'full_log': trunc(s.get('full_log'), 1500),
         'location': s.get('location'),
    }


def pivot_ips(core):
    out = []
    for ip in (core.get('src_ip'), core.get('dst_ip'), g(core, 'agent.ip')):
        if ip and isinstance(ip, str) and ip not in out:
            out.append(ip)
    return out


def entity_ctx(core):
    assets = load_json(ASSETS_FILE, {})
    allow = load_json(ALLOW_FILE, {})
    name = g(core, 'agent.name')
    asset = assets.get(name) or {'role': 'unknown', 'criticality': 'unknown', 'owner': 'unknown',
                                 'internet_facing': 'unknown'}
    ips = []
    for ip in (core.get('src_ip'), core.get('dst_ip')):
        if not ip:
            continue
        try:
            private = ipaddress.ip_address(ip).is_private
        except ValueError:
            private = None
        ips.append({'ip': ip, 'internal': private, 'allowlisted_as': (allow.get('ips') or {}).get(ip)})
    user = core.get('user')
    priv = [u.lower() for u in (assets.get('_privileged_users') or [])]
    return {'ref': 'ENT', 'asset': asset, 'ips': ips,
            'user': {'name': user, 'privileged': (user or '').lower() in priv if user else None}}


def sec(status, items=None, note=''):
    return {'status': status, 'items': items or [], 'note': note}


def related_wazuh(core, refs):
    should = []
    if g(core, 'agent.id'):
        should.append({'term': {'agent.id': g(core, 'agent.id')}})
    for ip in pivot_ips(core):
        for f in ('data.srcip', 'data.dstip', 'data.src_ip', 'data.dest_ip'):
            should.append({'term': {f: ip}})
    if not should:
        return sec('checked_nothing_found', note='pivot ke liye agent/IP nahi mila')
    body = {'size': 40, 'sort': [{'rule.level': 'desc'}, {'@timestamp': 'asc'}],
            'query': {'bool': {'filter': [tfilter(core['time'], WINDOW_MIN)],
                               'must_not': [{'ids': {'values': [core['alert_id']]}}],
                               'should': should, 'minimum_should_match': 1}}}
    hits = os_search(IDX_ALERTS, body)['hits']['hits']
    items = []
    for h in hits:
        s = h['_source']
        items.append({'ref': refs.next('W'), 'doc_id': h['_id'], 'time': s.get('@timestamp'),
                      'rule_id': g(s, 'rule.id'), 'level': g(s, 'rule.level'),
                      'description': g(s, 'rule.description'), 'groups': g(s, 'rule.groups'),
                      'agent': g(s, 'agent.name'), 'mitre': g(s, 'rule.mitre.id'),
                      'src': g(s, 'data.srcip') or g(s, 'data.src_ip'),
                      'dst': g(s, 'data.dstip') or g(s, 'data.dest_ip')})
    return sec('ok' if items else 'checked_nothing_found', items)


def suricata_section(core, refs):
    if not alive(IDX_SURICATA, 'data.alert.signature'):
        return sec('source_unavailable', note='Suricata alerts Wazuh Indexer mein ingest nahi ho rahe')
    should = []
    for ip in pivot_ips(core):
        should += [{'term': {'data.src_ip': ip}}, {'term': {'data.dest_ip': ip}}]
    if not should:
        return sec('checked_nothing_found', note='koi IP nahi')
    body = {'size': 150, 'sort': [{'@timestamp': 'asc'}],
            'query': {'bool': {'filter': [{'exists': {'field': 'data.alert.signature'}},
                                          tfilter(core['time'], WINDOW_MIN)],

                               'should': should, 'minimum_should_match': 1}}}
    hits = os_search(IDX_SURICATA, body)['hits']['hits']
    groups = {}
    for h in hits:
        s = h['_source']
        key = (g(s, 'data.alert.signature'), g(s, 'data.alert.signature_id'), g(s, 'data.alert.severity'))
        e = groups.setdefault(key, {'count': 0, 'first': s.get('@timestamp'), 'last': None, 'pairs': set(),
                                    'flow_ids': set(), 'doc_ids': []})
        e['count'] += 1
        e['last'] = s.get('@timestamp')
        e['pairs'].add('%s->%s:%s' % (g(s, 'data.src_ip'), g(s, 'data.dest_ip'), g(s, 'data.dest_port')))
        if g(s, 'data.flow_id'):
            e['flow_ids'].add(str(g(s, 'data.flow_id')))
        if len(e['doc_ids']) < 3:
            e['doc_ids'].append(h['_id'])
    items = []
    for (sig, sid, sev), e in sorted(groups.items(), key=lambda kv: -kv[1]['count'])[:15]:
        items.append({'ref': refs.next('S'), 'signature': sig, 'sid': sid, 'severity': sev, 'count': e['count'],
                      'first': e['first'], 'last': e['last'], 'pairs': sorted(e['pairs'])[:5],
                      'flow_ids': sorted(e['flow_ids'])[:5], 'doc_ids': e['doc_ids']})
    return sec('ok' if items else 'checked_nothing_found', items)


ZEEK_CONN_LOC = '/opt/zeek/logs/current/conn.log'
ZEEK_DNS_LOC = '/opt/zeek/logs/current/dns.log'
ZEEK_SSL_LOC = '/opt/zeek/logs/current/ssl.log'
_CONN_COLS = ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'proto', 'service',
              'duration', 'orig_bytes', 'resp_bytes', 'conn_state']
_DNS_COLS = ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'proto', 'trans_id',
             'rtt', 'query', 'qclass', 'qclass_name', 'qtype', 'qtype_name', 'rcode', 'rcode_name',
             'AA', 'TC', 'RD', 'RA', 'Z', 'answers']
_SSL_COLS = ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'version', 'cipher',
             'curve', 'server_name']


def _zi(v):
    try:
        return int(float(v))
    except Exception:
        return 0


def _zeek_rows(loc, ips, core):
    should = [{'match_phrase': {'full_log': ip}} for ip in ips]
    body = {'size': 300, 'sort': [{'@timestamp': 'asc'}],
            'query': {'bool': {'filter': [{'term': {'location': loc}}, tfilter(core['time'], WINDOW_MIN)],
                                'should': should, 'minimum_should_match': 1}}}
    return os_search(IDX_ZEEK, body)['hits']['hits']


def _tsv(line, cols):
    parts = line.rstrip('\n').split('\t')
    if len(parts) < 6:
        return None
    return dict(zip(cols, parts))


def zeek_section(core, refs):
    probe = os_search(IDX_ZEEK, {'size': 0, 'track_total_hits': True, 'terminate_after': 1,
                                 'query': {'bool': {'filter': [{'term': {'location': ZEEK_CONN_LOC}},
                                                               {'range': {'@timestamp': {'gte': 'now-24h'}}}]}}})
    if not probe['hits']['total']['value']:
        return sec('source_unavailable', note='Zeek logs Wazuh Indexer/archives mein ingest nahi ho rahe')
    ips = pivot_ips(core)
    if not ips:
        return sec('checked_nothing_found', note='koi IP nahi')
    conn, dns, tls, files = [], [], [], []
    for h in _zeek_rows(ZEEK_CONN_LOC, ips, core):
        row = _tsv(h['_source'].get('full_log') or '', _CONN_COLS)
        if not row or not row.get('conn_state'):
            continue
        conn.append((h['_id'], {'id': {'orig_h': row.get('id.orig_h'), 'orig_p': row.get('id.orig_p'),
                                        'resp_h': row.get('id.resp_h'), 'resp_p': row.get('id.resp_p')},
                                 'conn_state': row.get('conn_state'), 'proto': row.get('proto'),
                                 'service': row.get('service'),
                                 'orig_bytes': _zi(row.get('orig_bytes')), 'resp_bytes': _zi(row.get('resp_bytes'))}))
    for h in _zeek_rows(ZEEK_DNS_LOC, ips, core):
        row = _tsv(h['_source'].get('full_log') or '', _DNS_COLS)
        if not row or not row.get('query'):
            continue
        dns.append((h['_id'], {'query': row.get('query'), 'rcode_name': row.get('rcode_name'),
                               'answers': row.get('answers')}))
    for h in _zeek_rows(ZEEK_SSL_LOC, ips, core):
        row = _tsv(h['_source'].get('full_log') or '', _SSL_COLS)
        if not row or not row.get('server_name'):
            continue
        tls.append((h['_id'], {'server_name': row.get('server_name')}))

    def top(counter, n):
        return sorted(counter.items(), key=lambda kv: -kv[1])[:n]

    items = []
    if conn:
        dsts, ports, states = {}, {}, {}
        out_b = in_b = 0
        for _, d in conn:
            r = (d.get('id') or {})
            dsts[r.get('resp_h')] = dsts.get(r.get('resp_h'), 0) + 1
            ports[str(r.get('resp_p'))] = ports.get(str(r.get('resp_p')), 0) + 1
            states[d.get('conn_state')] = states.get(d.get('conn_state'), 0) + 1
            out_b += int(d.get('orig_bytes') or 0)
            in_b += int(d.get('resp_bytes') or 0)
        items.append({'ref': refs.next('Z'), 'type': 'conn_summary', 'connections': len(conn),
                       'unique_dst_hosts': len(dsts), 'unique_dst_ports': len(ports),
                       'bytes_out': out_b, 'bytes_in': in_b, 'conn_states': dict(top(states, 8)),
                       'top_dst': top(dsts, 5), 'top_ports': top(ports, 8),
                       'doc_ids': [i for i, _ in conn[:3]]})
    if dns:
        names = {}
        nx = 0
        for _, d in dns:
            names[d.get('query')] = names.get(d.get('query'), 0) + 1
            if d.get('rcode_name') == 'NXDOMAIN':
                 nx += 1
        items.append({'ref': refs.next('Z'), 'type': 'dns_summary', 'queries': len(dns), 'nxdomain': nx,
                       'nxdomain_ratio': round(nx / len(dns), 2), 'top_queries': top(names, 10),
                       'doc_ids': [i for i, _ in dns[:3]]})
    if tls:
        sni = {}
        for _, d in tls:
            sni[d.get('server_name')] = sni.get(d.get('server_name'), 0) + 1
        items.append({'ref': refs.next('Z'), 'type': 'tls_sni', 'handshakes': len(tls), 'top_sni': top(sni, 10),
                       'doc_ids': [i for i, _ in tls[:3]]})
    if files:

        items.append({'ref': refs.next('Z'), 'type': 'files',
                      'files': [{'name': d.get('filename'), 'mime': d.get('mime_type'), 'sha256': d.get('sha256'),
                                 'md5': d.get('md5')} for _, d in files[:10]],
                      'doc_ids': [i for i, _ in files[:3]]})
    return sec('ok' if items else 'checked_nothing_found', items)


def endpoint_section(core, refs):
    aid = g(core, 'agent.id')
    if not alive(IDX_ENDPOINT, 'data.win.eventdata.image'):
        return sec('source_unavailable', note='Sysmon/process events ingest nahi ho rahe')
    if not aid:
        return sec('checked_nothing_found', note='agent id nahi')
    body = {'size': 60, 'sort': [{'@timestamp': 'asc'}],
            'query': {'bool': {'filter': [{'term': {'agent.id': aid}},
                                          {'exists': {'field': 'data.win.eventdata.image'}},
                                          tfilter(core['time'], WINDOW_MIN)]}}}
    hits = os_search(IDX_ENDPOINT, body)['hits']['hits']
    items = []
    for h in hits[:40]:
        s = h['_source']
        w = g(s, 'data.win.eventdata') or {}
        items.append({'ref': refs.next('E'), 'doc_id': h['_id'], 'time': s.get('@timestamp'),
                      'event_id': g(s, 'data.win.system.eventID'), 'image': w.get('image'),
                      'command_line': trunc(w.get('commandLine'), 300), 'parent_image': w.get('parentImage'),
                      'parent_command_line': trunc(w.get('parentCommandLine'), 200), 'hashes': w.get('hashes'),
                      'user': w.get('user'), 'dest_ip': w.get('destinationIp'), 'dest_port': w.get('destinationPort')})
    return sec('ok' if items else 'checked_nothing_found', items)


def enrichment_section(core, refs, endpoint):
    """Privacy: koi external TI lookup nahi. Sirf local IOC file + fleet prevalence."""
    ioc = load_ioc()
    cands = set(ip.lower() for ip in pivot_ips(core))
    for it in endpoint.get('items', []):
        for part in str(it.get('hashes') or '').replace(';', ',').split(','):
            if '=' in part:
                cands.add(part.split('=', 1)[1].strip().lower())
    if core.get('process') and core['process'].get('hashes'):
        for part in str(core['process']['hashes']).split(','):
            if '=' in part:
                cands.add(part.split('=', 1)[1].strip().lower())
    matches = sorted(c for c in cands if c in ioc)
    items = [{'ref': refs.next('T'), 'type': 'local_ioc', 'checked': len(cands), 'matches': matches,
              'source': 'local ioc file (no external lookup)'}]
    rid, aid = g(core, 'rule.id'), g(core, 'agent.id')
    body = {'size': 1, 'track_total_hits': True, 'sort': [{'@timestamp': 'asc'}],
            'query': {'bool': {'filter': [{'term': {'rule.id': rid}}, {'range': {'@timestamp': {'gte': 'now-7d'}}}]}},
            'aggs': {'hosts': {'cardinality': {'field': 'agent.id'}}}}
    r = os_search(IDX_ALERTS, body)
    fleet = {'ref': refs.next('P'), 'type': 'fleet_prevalence_7d', 'rule_id': rid,
             'alerts': r['hits']['total']['value'], 'hosts': g(r, 'aggregations.hosts.value')}
    if aid:
        body['query']['bool']['filter'].append({'term': {'agent.id': aid}})
        body['query']['bool']['filter'][1] = {'range': {'@timestamp': {'gte': 'now-30d'}}}
        r2 = os_search(IDX_ALERTS, body)
        fleet['same_rule_this_host_30d'] = r2['hits']['total']['value']
        h2 = r2['hits']['hits']
        fleet['first_seen_this_host_30d'] = g(h2[0]['_source'], '@timestamp') if h2 else None
    items.append(fleet)
    return sec('ok', items)


def history_section(core, refs):
    rows = q('SELECT v.alert_id, v.analyst_verdict, v.created_at FROM verdicts v JOIN queue qu ON qu.alert_id=v.alert_id '
             'WHERE qu.rule_id=? AND qu.agent=? AND v.analyst_verdict IS NOT NULL ORDER BY v.created_at DESC LIMIT 10',
             (str(g(core, 'rule.id')), g(core, 'agent.name')))
    if not rows:
        return sec('checked_nothing_found', note='is rule+host par koi analyst-confirmed verdict nahi')
    return sec('ok', [{'ref': refs.next('H'), 'alert_id': r['alert_id'], 'analyst_verdict': r['analyst_verdict'],
                       'when': time.strftime('%Y-%m-%d', time.gmtime(r['created_at']))} for r in rows])


# ---------------------------------------------------------------- Phase 6 sections

_jwt_cache = {'at': 0, 'tok': ''}


def _wazuh_jwt():
    if _jwt_cache['tok'] and time.time() - _jwt_cache['at'] < 600:
        return _jwt_cache['tok']
    r = requests.post(WAZUH_API_URL + '/security/user/authenticate', auth=(WAZUH_API_USER, WAZUH_API_PASS),
                      verify=False, timeout=12)
    r.raise_for_status()
    tok = (r.json().get('data') or {}).get('token', '')
    if not tok:
        raise RuntimeError('wazuh api token khaali')
    _jwt_cache.update({'at': time.time(), 'tok': tok})
    return tok


def forensics_section(core, refs):
    """Endpoint forensics (Velociraptor) via the forensics bridge: is host par
    kaunsi collections chali hain (koi NAYI collection launch nahi hoti)."""
    aid = g(core, 'agent.id')
    if not aid:
        return sec('checked_nothing_found', note='agent id nahi')
    if not WAZUH_API_USER:
        return sec('source_unavailable', note='forensics bridge ki config (WAZUH_API_USER) nahi mili')
    r = requests.get(BRIDGE_URL + '/flows', params={'agent_id': aid},
                     headers={'Authorization': 'Bearer ' + _wazuh_jwt()}, timeout=25)
    r.raise_for_status()
    d = r.json()
    if not d.get('ok'):
        return sec('checked_nothing_found', note=(d.get('error') or 'forensics client mapped nahi'))
    import datetime as _dt
    center = _dt.datetime.fromisoformat(str(core['time']).replace('Z', '+00:00')).timestamp()
    win = WINDOW_MIN * 60

    def _epoch(v):
        try:
            return float(v)
        except Exception:
            try:
                return _dt.datetime.fromisoformat(str(v).replace('Z', '+00:00')).timestamp()
            except Exception:
                return 0

    flows = d.get('flows') or []
    in_win = [f for f in flows if abs(_epoch(f.get('create_time')) - center) <= win]
    latest = flows[0] if flows else None
    item = {'ref': refs.next('V'), 'type': 'velociraptor_flows', 'client_id': d.get('client_id'),
            'last_seen_at': d.get('last_seen_at'), 'flows_total': len(flows),
            'flows_in_window': len(in_win),
            'latest_flow': ({'flow_id': latest.get('flow_id'), 'state': latest.get('state'),
                             'create_time': latest.get('create_time')} if latest else None)}
    return sec('ok' if in_win else 'checked_nothing_found', [item],
               note='' if in_win else 'window mein koi forensics collection nahi chali')


def cases_section(core, refs):
    """Case management + SOAR history: pivot IP / agent se match hone wale cases
    (case descriptions mein SOAR ke actions bhi log hote hain)."""
    if not IRIS_API_URL or not IRIS_API_TOKEN:
        return sec('source_unavailable', note='case management ki config nahi mili')
    r = requests.get(IRIS_API_URL + '/manage/cases/list',
                     headers={'Authorization': 'Bearer ' + IRIS_API_TOKEN}, verify=False, timeout=15)
    r.raise_for_status()
    data = r.json()
    cases = data.get('data') if isinstance(data, dict) else data
    if isinstance(cases, dict):
        cases = cases.get('cases') or []
    needles = [ip.lower() for ip in pivot_ips(core)]
    aname = (g(core, 'agent.name') or '').lower()
    if aname:
        needles.append(aname)
    items = []
    for c in cases or []:
        if not isinstance(c, dict):
            continue
        blob = ((c.get('case_name') or '') + ' ' + (c.get('case_description') or '')).lower()
        if needles and not any(n in blob for n in needles):
            continue
        items.append({'ref': refs.next('C'), 'case_id': c.get('case_id') or c.get('soc_id'),
                      'name': trunc(c.get('case_name'), 140),
                      'status': c.get('case_status') or c.get('status') or c.get('state'),
                      'opened': c.get('case_open_date') or c.get('creation_date') or c.get('open_date')})
        if len(items) >= 8:
            break
    return sec('ok' if items else 'checked_nothing_found', items)


def intel_section(core, refs):
    """Deep intel: MISP mein pivot IPs / process hashes ki maujoodgi."""
    if not MISP_API_URL or not MISP_API_TOKEN:
        return sec('source_unavailable', note='threat intel (MISP) ki config nahi mili')
    cands = list(pivot_ips(core))
    proc = core.get('process') or {}
    for part in str(proc.get('hashes') or '').replace(';', ',').split(','):
        if '=' in part:
            cands.append(part.split('=', 1)[1].strip())
    cands = [c for c in dict.fromkeys(cands) if c][:4]
    if not cands:
        return sec('checked_nothing_found', note='check karne ke liye IP/hash nahi')
    items = []
    for v in cands:
        r = requests.post(MISP_API_URL + '/attributes/restSearch',
                          json={'returnFormat': 'json', 'value': v, 'limit': 10},
                          headers={'Authorization': MISP_API_TOKEN, 'Accept': 'application/json',
                                   'Content-Type': 'application/json'}, verify=False, timeout=15)
        r.raise_for_status()
        attrs = ((r.json().get('response') or {}).get('Attribute')) or []
        for a in attrs[:5]:
            items.append({'ref': refs.next('I'), 'value': v, 'misp_type': a.get('type'),
                          'category': a.get('category'), 'event_id': a.get('event_id'),
                          'comment': trunc(a.get('comment'), 120)})
    return sec('ok' if items else 'checked_nothing_found', items,
               note='MISP mein %d value(s) check hue' % len(cands))


def sessions_section(core, refs):
    """Network sessions (Arkime): pivot IPs ke sessions alert window mein."""
    if not ARKIME_API_URL or not ARKIME_USER:
        return sec('source_unavailable', note='sessions (Arkime) ki config nahi mili')
    ips = pivot_ips(core)[:3]
    if not ips:
        return sec('checked_nothing_found', note='koi IP nahi')
    import datetime as _dt
    center = _dt.datetime.fromisoformat(str(core['time']).replace('Z', '+00:00')).timestamp()
    expr = ' || '.join('(ip.src == %s || ip.dst == %s)' % (ip, ip) for ip in ips)
    r = requests.get(ARKIME_API_URL + '/api/sessions',
                     params={'startTime': int(center - WINDOW_MIN * 60), 'stopTime': int(center + WINDOW_MIN * 60),
                             'expression': expr, 'length': 25, 'order': 'firstPacket:desc',
                             'fields': 'srcIp,srcPort,dstIp,dstPort,protocol,totBytes,totPackets,firstPacket,lastPacket'},
                     auth=requests.auth.HTTPDigestAuth(ARKIME_USER, ARKIME_PASS), timeout=20)
    r.raise_for_status()
    d = r.json()
    rows = d.get('data') or []
    total_bytes = 0
    pairs = {}
    sample = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        src = row.get('source') or {}
        dst = row.get('destination') or {}
        net = row.get('network') or {}
        b = _zi(net.get('bytes', row.get('totBytes', 0)))
        total_bytes += b
        key = '%s:%s -> %s:%s' % (src.get('ip'), src.get('port'), dst.get('ip'), dst.get('port'))
        pairs[key] = pairs.get(key, 0) + 1
        if len(sample) < 5:
            proto = row.get('protocol')
            if isinstance(proto, list):
                proto = ','.join(str(x) for x in proto)
            sample.append({'src': '%s:%s' % (src.get('ip'), src.get('port')),
                           'dst': '%s:%s' % (dst.get('ip'), dst.get('port')),
                           'proto': proto, 'bytes': b,
                           'packets': _zi(net.get('packets', row.get('totPackets', 0)))})
    item = {'ref': refs.next('K'), 'type': 'arkime_sessions',
            'sessions': d.get('recordsFiltered', len(rows)),
            'top_pairs': sorted(pairs.items(), key=lambda kv: -kv[1])[:5],
            'sample': sample}
    if total_bytes:
        item['bytes_in_sample'] = total_bytes
    return sec('ok' if rows else 'checked_nothing_found', [item] if rows else [])


LATE_TACTICS = {'Command and Control', 'Exfiltration', 'Impact', 'Lateral Movement', 'Credential Access'}
OFFICE = ('winword', 'excel', 'outlook', 'powerpnt')
SHELLS = ('powershell', 'cmd.exe', 'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32')


def prescore(core, ent, secs):
    lvl = int(core['rule'].get('level') or 0)
    score = {11: 30, 12: 40, 13: 50, 14: 60}.get(lvl, 70 if lvl >= 15 else 20)
    sig = ['rule level %d (base %d)' % (lvl, score)]

    def add(pts, why):
        nonlocal score
        score += pts

        sig.append('%+d %s' % (pts, why))

    for i in ent['ips']:
        if i['internal'] is False and i['ip'] == core.get('src_ip'):
            add(10, 'external source IP')
        if i['allowlisted_as']:
            add(-20, 'allowlisted IP (%s)' % i['allowlisted_as'])
    if ent['asset'].get('criticality') in ('high', 'critical'):
        add(10, 'critical asset')
    if set(core['rule'].get('mitre_tactic') or []) & LATE_TACTICS:
        add(10, 'late-stage MITRE tactic')
    for it in secs['suricata']['items']:
        if it.get('severity') in (1, '1'):
            add(10, 'Suricata severity-1 alert on same IPs')
            break
    if secs['suricata']['items']:
        add(5, 'Suricata alerts correlate with same IPs')
    for it in secs['zeek']['items']:
        if it['type'] == 'dns_summary' and it['queries'] >= 20 and it['nxdomain_ratio'] > 0.5:
            add(10, 'high NXDOMAIN ratio (possible DGA)')
        if it['type'] == 'conn_summary' and (it['unique_dst_hosts'] >= 50 or it['unique_dst_ports'] >= 100):
            add(10, 'wide connection fan-out (scan-like)')
    for it in secs['endpoint']['items']:
        pi, im = (it.get('parent_image') or '').lower(), (it.get('image') or '').lower()
        if any(o in pi for o in OFFICE) and any(sh in im for sh in SHELLS):
            add(20, 'office app spawned a shell/LOLBin')
            break
    for it in secs['enrichment']['items']:
        if it.get('type') == 'local_ioc' and it.get('matches'):
            add(30, 'IOC match: %s' % ', '.join(it['matches'][:3]))
    score = max(0, min(100, score))
    return {'ref': 'SCORE', 'score': score, 'band': 'high' if score >= 70 else 'medium' if score >= 40 else 'low',
            'signals': sig, 'note': 'code-computed hint, LLM ko override karne par reason likhna lazmi'}


def shrink(pkg):
    while len(json.dumps(pkg)) > MAX_BUNDLE_CHARS:
        sections = [k for k in ('wazuh_related', 'endpoint', 'suricata', 'zeek') if pkg[k]['items']]
        if not sections:
            break
        k = max(sections, key=lambda x: len(pkg[x]['items']))
        pkg[k]['items'].pop()
        pkg[k]['note'] = (pkg[k].get('note') or '') + ' [trimmed for size]'
    return pkg


def run_section(fn, *a):
    try:
        return fn(*a)
    except Exception as e: # "nahi mila" aur "check fail hua" ka farq
        return sec('query_failed', note=trunc(e, 200))


def build_evidence(alert_id, rebuild=False):
    if not rebuild:
        r = q('SELECT package FROM evidence WHERE alert_id=?', (alert_id,))
        if r:
            return json.loads(r[0]['package'])
    doc = fetch_alert(alert_id)
    if not doc:
        raise HTTPException(404, 'alert not found')
    core = core_of(doc)
    refs = Refs()
    ent = entity_ctx(core)
    secs = {'wazuh_related': run_section(related_wazuh, core, refs),
            'suricata': run_section(suricata_section, core, refs),
            'zeek': run_section(zeek_section, core, refs),
            'endpoint': run_section(endpoint_section, core, refs)}
    secs['enrichment'] = run_section(enrichment_section, core, refs, secs['endpoint'])
    secs['history'] = run_section(history_section, core, refs)
    secs['forensics'] = run_section(forensics_section, core, refs)
    secs['cases'] = run_section(cases_section, core, refs)
    secs['intel'] = run_section(intel_section, core, refs)
    secs['sessions'] = run_section(sessions_section, core, refs)
    pkg = {'alert': core, 'entities': ent, **secs, 'followups': [], 'prescore': prescore(core, ent, secs),
           'checks_run': [{'check': k, 'status': v['status']} for k, v in secs.items()],
           'window_minutes': WINDOW_MIN, 'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
    pkg = shrink(pkg)
    ex('INSERT OR REPLACE INTO evidence(alert_id, package, built_at) VALUES(?,?,?)',
       (alert_id, json.dumps(pkg), time.time()))
    return pkg


def collect_refs(obj, out=None):
    out = set() if out is None else out
    if isinstance(obj, dict):
        if isinstance(obj.get('ref'), str):
            out.add(obj['ref'])
        for v in obj.values():
            collect_refs(v, out)

    elif isinstance(obj, list):
        for v in obj:
            collect_refs(v, out)
    return out


# ---------------------------------------------------------------- follow-up search
SOURCES = {
    'wazuh': {'index': lambda: IDX_ALERTS, 'extra': None,
              'ip': ['data.srcip', 'data.dstip', 'data.src_ip', 'data.dest_ip'], 'agent_id': ['agent.id'],
              'user': ['data.srcuser', 'data.dstuser', 'data.win.eventdata.user', 'data.win.eventdata.targetUserName']},
    'suricata': {'index': lambda: IDX_SURICATA, 'extra': 'data.alert.signature',
                 'ip': ['data.src_ip', 'data.dest_ip'], 'agent_id': ['agent.id'], 'user': []},
    'zeek': {'index': lambda: IDX_ZEEK, 'extra': 'data.id.orig_h',
             'ip': ['data.id.orig_h', 'data.id.resp_h'], 'agent_id': [], 'user': []},
    'endpoint': {'index': lambda: IDX_ENDPOINT, 'extra': 'data.win.eventdata.image',
                 'ip': ['data.win.eventdata.destinationIp', 'data.win.eventdata.sourceIp'], 'agent_id': ['agent.id'],
                 'user': ['data.win.eventdata.user']},
}
COMPACT = ['rule.id', 'rule.level', 'rule.description', 'agent.name', 'data.srcip', 'data.dstip', 'data.src_ip',
           'data.dest_ip', 'data.dest_port', 'data.alert.signature', 'data.alert.severity', 'data.id.orig_h',
           'data.id.resp_h', 'data.id.resp_p', 'data.conn_state', 'data.query', 'data.rcode_name',
           'data.server_name', 'data.win.eventdata.image', 'data.win.eventdata.commandLine',
           'data.win.eventdata.parentImage', 'data.win.eventdata.user']


class QueryReq(BaseModel):
    alert_id: str
    source: str
    key: str
    value: str
    minutes: int = 15
    limit: int = 30


class QueueReq(BaseModel):
    alert_id: str
    rebuild: bool = True


class FailReq(BaseModel):
    reason: str = ''


class FeedbackReq(BaseModel):
    analyst_verdict: str
    note: str = ''


class VerdictIn(BaseModel):
    alert_id: str
    model: str = ''
    verdict: str
    confidence: float = 0.0
    summary: str = ''
    mitre: List[Any] = []
    findings: List[Any] = []
    data_gaps: List[Any] = []
    recommended_actions: List[Any] = []
    overrides_prescore: bool = False
    override_reason: str = ''


# ---------------------------------------------------------------- app
app = FastAPI(title='LuckyOne Evidence Gateway')


def auth(request: Request, authorization: str = Header(default='')):
    if not TOKEN:
        raise HTTPException(500, 'GATEWAY_TOKEN set nahi hai')
    given = authorization[7:] if authorization.startswith('Bearer ') else ''
    if not hmac.compare_digest(given.encode(), TOKEN.encode()):
        raise HTTPException(401, 'unauthorized')
    ex('INSERT INTO audit(ts, action, detail) VALUES(?,?,?)',
       (time.time(), request.method + ' ' + request.url.path, trunc(request.url.query, 200)))


def poll_once():
    last = get_state('checkpoint', 'now-%dh' % BACKFILL_HOURS)
    body = {'size': 200, 'sort': [{'@timestamp': 'asc'}],
            'query': {'bool': {'filter': [{'range': {'rule.level': {'gte': MIN_LEVEL}}},
                                          {'range': {'@timestamp': {'gte': last}}}]}}}
    hits = os_search(IDX_ALERTS, body)['hits']['hits']
    newest = None
    for h in hits:
        s = h['_source']

        ex('INSERT OR IGNORE INTO queue(alert_id, level, rule_id, agent, alert_ts, status, claimed_at, created_at) '
           'VALUES(?,?,?,?,?,?,?,?)', (h['_id'], g(s, 'rule.level'), str(g(s, 'rule.id')), g(s, 'agent.name'),
                                      s.get('@timestamp'), 'queued', None, time.time()))
        newest = s.get('@timestamp') or newest
    if newest:
        set_state('checkpoint', newest)
    return len(hits)


def poll_loop():
    while True:
        try:
            poll_once()
        except Exception as e:
            print('poll error:', e, flush=True)
        time.sleep(POLL_SECONDS)


@app.on_event('startup')
def _start():
    if os.getenv('DISABLE_POLLER') != '1':
        threading.Thread(target=poll_loop, daemon=True).start()


@app.get('/health')
def health():
    ok = True
    try:
        requests.get(OS_URL, auth=(OS_USER, OS_PASS), verify=OS_VERIFY, timeout=5).raise_for_status()
    except Exception:
        ok = False
    return {'gateway': True, 'indexer_reachable': ok, 'min_level': MIN_LEVEL}


@app.get('/v1/queue/next')
def queue_next(n: int = 1, _=Depends(auth)):
    ex("UPDATE queue SET status='queued' WHERE status='claimed' AND claimed_at < ?", (time.time() - CLAIM_TIMEOUT,))
    rows = q("SELECT alert_id, level, rule_id, agent, alert_ts FROM queue WHERE status='queued' "
             "ORDER BY level DESC, alert_ts ASC LIMIT ?", (max(1, min(n, 10)),))
    out = []
    for r in rows:
        ex("UPDATE queue SET status='claimed', claimed_at=? WHERE alert_id=?", (time.time(), r['alert_id']))
        out.append(dict(r))
    return {'items': out}


@app.post('/v1/queue/enqueue')
def enqueue(req: QueueReq, _=Depends(auth)):
    doc = fetch_alert(req.alert_id)
    if not doc:
        raise HTTPException(404, 'alert not found')
    s = doc['_source']
    ex('INSERT OR REPLACE INTO queue(alert_id, level, rule_id, agent, alert_ts, status, claimed_at, created_at) '
       'VALUES(?,?,?,?,?,?,?,?)', (doc['_id'], g(s, 'rule.level'), str(g(s, 'rule.id')), g(s, 'agent.name'),
                                  s.get('@timestamp'), 'queued', None, time.time()))
    if req.rebuild:
        ex('DELETE FROM evidence WHERE alert_id=?', (req.alert_id,))
    return {'ok': True}


@app.post('/v1/queue/{alert_id}/fail')
def queue_fail(alert_id: str, req: FailReq, _=Depends(auth)):
    ex("UPDATE queue SET status='failed' WHERE alert_id=?", (alert_id,))
    ex('INSERT OR REPLACE INTO verdicts(alert_id, verdict, confidence, body, notes, created_at) VALUES(?,?,?,?,?,?)',
       (alert_id, 'needs_review', 0, json.dumps({'error': req.reason}), 'engine/LLM failure', time.time()))
    return {'ok': True, 'final_verdict': 'needs_review'}


@app.get('/v1/evidence/{alert_id}')
def evidence(alert_id: str, rebuild: bool = False, _=Depends(auth)):
    return build_evidence(alert_id, rebuild)


@app.post('/v1/query')
def follow_up(req: QueryReq, _=Depends(auth)):
    cfg = SOURCES.get(req.source)
    if not cfg or req.key not in ('ip', 'agent_id', 'user') or not cfg[req.key]:
        raise HTTPException(422, 'source/key combination allowed nahi')
    pkg = build_evidence(req.alert_id)
    center = pkg['alert']['time']
    minutes = max(1, min(req.minutes, 120))
    filters = [tfilter(center, minutes)]
    if cfg['extra']:
        filters.append({'exists': {'field': cfg['extra']}})
    should = [{'term': {f: req.value}} for f in cfg[req.key]]
    body = {'size': max(1, min(req.limit, 50)), 'sort': [{'@timestamp': 'asc'}], '_source': ['@timestamp'] + COMPACT,

            'query': {'bool': {'filter': filters, 'should': should, 'minimum_should_match': 1}}}
    hits = os_search(cfg['index'](), body)['hits']['hits']
    refs = Refs({'F': len(collect_refs(pkg.get('followups')))})
    items = []
    for h in hits:
        s = h['_source']
        row = {'ref': refs.next('F'), 'doc_id': h['_id'], 'time': s.get('@timestamp')}
        for f in COMPACT:
            v = g(s, f)
            if v is not None:
                row[f] = trunc(v, 300)
        items.append(row)
    status = 'ok' if items else 'checked_nothing_found'
    pkg['followups'].append({'query': req.dict(), 'status': status, 'items': items})
    ex('UPDATE evidence SET package=? WHERE alert_id=?', (json.dumps(pkg), req.alert_id))
    return {'status': status, 'items': items}


@app.post('/v1/verdicts')
def post_verdict(v: VerdictIn, _=Depends(auth)):
    if v.verdict not in VERDICTS:
        raise HTTPException(422, 'verdict allowed values: ' + ', '.join(VERDICTS))
    r = q('SELECT package FROM evidence WHERE alert_id=?', (v.alert_id,))
    if not r:
        raise HTTPException(404, 'is alert ka evidence package maujood nahi')
    pkg = json.loads(r[0]['package'])
    valid = collect_refs(pkg) | {'ALERT'}
    bad = sorted({e for f in v.findings if isinstance(f, dict) for e in (f.get('evidence_ids') or []) if e not in valid})
    if bad:
        raise HTTPException(422, 'unknown evidence refs: %s (valid refs: %s)' % (bad, sorted(valid)))
    final, notes = v.verdict, []
    cited = any(isinstance(f, dict) and f.get('evidence_ids') for f in v.findings)
    failed = [k for k, s in pkg.items() if isinstance(s, dict) and s.get('status') == 'query_failed']
    if final == 'benign' and not cited:
        final = 'needs_more_data'
        notes.append('benign verdict bina evidence citation ke -> needs_more_data')
    if final == 'benign' and failed:
        final = 'needs_more_data'
        notes.append('benign verdict lekin checks fail hue: %s' % failed)
    if final == 'benign' and pkg['prescore']['score'] >= 70 and not v.overrides_prescore:
        final = 'needs_review'
        notes.append('benign verdict high pre-score (%d) ke khilaf bina override reason ke' % pkg['prescore']['score'])
    # Phase 6: confidence cap — independent evidence sources ki tadaad ke hisaab se.
    _INDEP = ('suricata', 'zeek', 'endpoint', 'forensics', 'cases', 'intel', 'sessions')
    _n_indep = sum(1 for k in _INDEP
                   if isinstance(pkg.get(k), dict) and pkg[k].get('status') == 'ok' and pkg[k].get('items'))
    _cap = 60 if _n_indep == 0 else (75 if _n_indep == 1 else 100)
    conf, body = v.confidence, v.dict()
    if conf > _cap:
        notes.append('confidence %s -> %d capped: sirf %d independent evidence source(s) support karte hain'
                     % (conf, _cap, _n_indep))
        conf = _cap
        body['confidence'] = _cap
    ex('INSERT OR REPLACE INTO verdicts(alert_id, verdict, confidence, body, notes, created_at) VALUES(?,?,?,?,?,?)',
       (v.alert_id, final, conf, json.dumps(body), '; '.join(notes), time.time()))
    ex("UPDATE queue SET status='done' WHERE alert_id=?", (v.alert_id,))
    return {'ok': True, 'final_verdict': final, 'notes': notes}


@app.get('/v1/verdicts')
def list_verdicts(limit: int = 50, since: float = 0, _=Depends(auth)):
    rows = q('SELECT v.alert_id, v.verdict, v.confidence, v.body, v.notes, v.created_at, v.analyst_verdict, '
             'qu.level, qu.rule_id, qu.agent FROM verdicts v LEFT JOIN queue qu ON qu.alert_id=v.alert_id '
             'WHERE v.created_at > ? ORDER BY v.created_at DESC LIMIT ?', (since, max(1, min(limit, 500))))
    out = []
    for r in rows:
        d = dict(r)
        d['body'] = json.loads(d['body'] or '{}')
        out.append(d)
    return {'items': out}


@app.post('/v1/verdicts/{alert_id}/feedback')
def feedback(alert_id: str, req: FeedbackReq, _=Depends(auth)):
    ex('UPDATE verdicts SET analyst_verdict=?, analyst_note=? WHERE alert_id=?',
       (req.analyst_verdict, req.note, alert_id))
    return {'ok': True}
