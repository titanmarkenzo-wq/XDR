#!/usr/bin/env node
/**
 * XDR Bridge Server — Zeek + Suricata
 * VM pe run karo: node xdr-bridge.mjs
 * Dashboard se: ZEEK_API_URL=http://VM_IP:8788
 *               SURICATA_API_URL=http://VM_IP:8788
 */

import { createServer } from 'node:http'
import { timingSafeEqual } from 'node:crypto'
import { createReadStream, statSync, readdirSync, readFileSync } from 'node:fs'
import { gunzipSync } from 'node:zlib'
import { createInterface } from 'node:readline'

const PORT = Number(process.env.BRIDGE_PORT || 8788)
const HOST = process.env.BRIDGE_HOST || '127.0.0.1'
const SURICATA_EVE = process.env.SURICATA_EVE_PATH || '/var/log/suricata/eve.json'
const ZEEK_LOG_DIR = process.env.ZEEK_LOG_DIR || '/opt/zeek/logs/current'
// Keep the bridge read-only: this is the maximum number of recent records
// returned per source. Override it for smaller installations if required.
const configuredMaxEvents = Number(process.env.MAX_EVENTS || 150000)
// The source files may contain millions of rows, but a single bridge response
// must remain bounded. Use pagination/indexed storage for deeper history.
const MAX_EVENTS = Number.isFinite(configuredMaxEvents)
  ? Math.min(150000, Math.max(1, configuredMaxEvents))
  : 150000
const DEFAULT_PAGE_SIZE = 200
const MAX_PAGE_SIZE = 100000
// 150k JSON/TSV rows can be larger than the old 2 MiB tail window. The bridge
// still reads only the tail of each file, bounded by this safety limit.
const configuredMaxReadBytes = Number(process.env.BRIDGE_MAX_READ_BYTES || 128 * 1024 * 1024)
const MAX_READ_BYTES = Number.isFinite(configuredMaxReadBytes)
  ? Math.max(2 * 1024 * 1024, configuredMaxReadBytes)
  : 128 * 1024 * 1024
const BRIDGE_TOKEN = process.env.BRIDGE_TOKEN || ''
const CORS_ORIGIN = process.env.BRIDGE_CORS_ORIGIN || process.env.CORS_ORIGIN || 'http://localhost:5173'

function tokenMatches(candidate) {
  if (!BRIDGE_TOKEN || !candidate) return false
  const expected = Buffer.from(BRIDGE_TOKEN)
  const received = Buffer.from(candidate)
  return expected.length === received.length && timingSafeEqual(expected, received)
}

function authorized(req) {
  if (!BRIDGE_TOKEN) return false
  const authorization = req.headers.authorization || ''
  const bearer = authorization.startsWith('Bearer ') ? authorization.slice(7) : ''
  return tokenMatches(bearer) || tokenMatches(req.headers['x-api-key'])
}

// ── Utility: tail last N lines of a large file efficiently ───────────────────
async function tailFile(filePath, maxLines = MAX_EVENTS) {
  return new Promise((resolve) => {
    let lines = []
    try {
      const stat = statSync(filePath)
      if (!stat.isFile()) return resolve([])

      // Read a bounded tail so large eve.json/Zeek files can supply MAX_EVENTS.
      const chunkSize = Math.min(stat.size, MAX_READ_BYTES)
      const start = stat.size - chunkSize

      const stream = createReadStream(filePath, { start: start > 0 ? start : 0 })
      const rl = createInterface({ input: stream, crlfDelay: Infinity })

      rl.on('line', (line) => { if (line.trim()) lines.push(line) })
      rl.on('close', () => {
        // Last maxLines lao
        resolve(lines.slice(-maxLines))
      })
      rl.on('error', () => resolve([]))
      stream.on('error', () => resolve([]))
    } catch {
      resolve([])
    }
  })
}

// Stream the complete source file while retaining only the requested window
// from the newest end. This keeps memory bounded even when the file contains
// millions of records; page 2 does not require page 1 to be held in memory.
async function readFilePage(filePath, { offset = 0, limit = DEFAULT_PAGE_SIZE, parse }) {
  return new Promise((resolve) => {
    const safeOffset = Math.max(0, Number(offset) || 0)
    const safeLimit = Math.max(1, Math.min(MAX_PAGE_SIZE, Number(limit) || DEFAULT_PAGE_SIZE))
    const keep = safeOffset + safeLimit
    const ring = []
    let total = 0
    let writeIndex = 0
    try {
      const stream = createReadStream(filePath)
      const rl = createInterface({ input: stream, crlfDelay: Infinity })
      rl.on('line', (line) => {
        if (!line.trim()) return
        const value = parse(line)
        if (value === undefined || value === null) return
        if (ring.length < keep) ring.push(value)
        else {
          ring[writeIndex] = value
          writeIndex = (writeIndex + 1) % keep
        }
        total += 1
      })
      rl.on('close', () => {
        const ordered = []
        if (ring.length) {
          const start = ring.length < keep ? 0 : writeIndex
          for (let i = 0; i < ring.length; i += 1)
            ordered.push(ring[(start + i) % ring.length])
        }
        const newestFirst = ordered.reverse()
        resolve({
          items: newestFirst.slice(safeOffset, safeOffset + safeLimit),
          total,
          offset: safeOffset,
          limit: safeLimit,
          hasMore: safeOffset + safeLimit < total,
        })
      })
      rl.on('error', () => resolve({ items: [], total: 0, offset: safeOffset, limit: safeLimit, hasMore: false }))
      stream.on('error', () => resolve({ items: [], total: 0, offset: safeOffset, limit: safeLimit, hasMore: false }))
    } catch {
      resolve({ items: [], total: 0, offset: safeOffset, limit: safeLimit, hasMore: false })
    }
  })
}

// ── Parse Suricata EVE JSON ───────────────────────────────────────────────────
async function getSuricataEvents(filter = {}) {
  const lines = await tailFile(SURICATA_EVE, MAX_EVENTS)
  const events = []

  for (const line of lines) {
    try {
      const ev = JSON.parse(line)
      // Filter by event_type if requested
      if (filter.type && ev.event_type !== filter.type) continue
      events.push(ev)
    } catch { /* skip malformed lines */ }
  }

  return events.reverse() // newest first
}

async function getSuricataPage(filter = {}, page = {}) {
  return readFilePage(SURICATA_EVE, {
    ...page,
    parse: (line) => {
      try {
        const event = JSON.parse(line)
        return filter.type && event.event_type !== filter.type ? undefined : event
      } catch {
        return undefined
      }
    },
  })
}

// ── Zeek: read the #fields header line from the START of the file ────────────
// (tailFile only reads the last chunk of large files, so the header — which
// is always at the top — would otherwise be missed once the log grows.)
async function getZeekFields(filePath) {
  return new Promise((resolve) => {
    try {
      const stream = createReadStream(filePath)
      const rl = createInterface({ input: stream, crlfDelay: Infinity })
      let fields = []
      rl.on('line', (line) => {
        if (line.startsWith('#fields')) {
          fields = line.slice(8).split('\t')
          rl.close()
        } else if (!line.startsWith('#') && fields.length === 0) {
          // Reached data rows without finding a header — bail out
          rl.close()
        }
      })
      rl.on('close', () => resolve(fields))
      rl.on('error', () => resolve([]))
      stream.on('error', () => resolve([]))
    } catch {
      resolve([])
    }
  })
}

// ── Parse Zeek TSV log ────────────────────────────────────────────────────────
async function parseZeekLog(filename) {
  const filePath = `${ZEEK_LOG_DIR}/${filename}`
  const fields = await getZeekFields(filePath)
  const lines = await tailFile(filePath, MAX_EVENTS)

  const rows = []
  for (const line of lines) {
    if (line.startsWith('#')) continue
    if (!fields.length) continue

    const parts = line.split('\t')
    const obj = {}
    fields.forEach((f, i) => {
      obj[f] = parts[i] === '-' ? null : parts[i]
    })
    rows.push(obj)
  }

  return rows.reverse() // newest first
}

function zeekFileSet(filename) {
  // Chronological: yesterday's rotated archives, today's, then the live file.
  const base = filename.replace(/\.log$/, '')
  const parent = ZEEK_LOG_DIR.replace(/\/current\/?$/, '')
  const days = [new Date(Date.now() - 86400000).toISOString().slice(0, 10), new Date().toISOString().slice(0, 10)]
  const files = []
  for (const day of days) {
    try {
      for (const f of readdirSync(`${parent}/${day}`).filter((x) => x.startsWith(`${base}.`) && x.endsWith('.log.gz')).sort())
        files.push(`${parent}/${day}/${f}`)
    } catch { /* no archive dir for that day */ }
  }
  files.push(`${ZEEK_LOG_DIR}/${filename}`)
  return files
}

async function readZeekFileRows(filePath) {
  const isGz = filePath.endsWith('.gz')
  let text = ''
  try {
    text = isGz
      ? gunzipSync(readFileSync(filePath)).toString('utf8')
      : (await tailFile(filePath, MAX_EVENTS)).join('\n')
  } catch { return [] }
  const lines = text.split('\n')
  const fieldsLine = lines.find((l) => l.startsWith('#fields'))
  let fields = fieldsLine ? fieldsLine.slice(8).split('\t') : []
  if (!fields.length && !isGz) fields = await getZeekFields(filePath)
  if (!fields.length) return []
  const rows = []
  for (const line of lines) {
    if (!line || line.startsWith('#')) continue
    const parts = line.split('\t')
    const obj = {}
    fields.forEach((field, index) => { obj[field] = parts[index] === '-' ? null : parts[index] })
    rows.push(obj)
  }
  return rows
}

async function parseZeekPage(filename, page = {}) {
  const offset = Math.max(0, Number(page.offset) || 0)
  const limit = Math.max(1, Math.min(MAX_PAGE_SIZE, Number(page.limit) || DEFAULT_PAGE_SIZE))
  let rows = []
  for (const filePath of zeekFileSet(filename))
    rows = rows.concat(await readZeekFileRows(filePath))
  const q = String(page.q || '').trim().toLowerCase()
  if (q) rows = rows.filter((row) => Object.values(row).join(' ').toLowerCase().includes(q))
  const newestFirst = rows.reverse()
  return {
    items: newestFirst.slice(offset, offset + limit),
    total: rows.length,
    offset,
    limit,
    hasMore: offset + limit < rows.length,
  }
}

// ── Normalize Suricata alert for dashboard ────────────────────────────────────
function normalizeSuricataAlert(ev) {
  const alert = ev.alert || {}
  const level = alert.severity
  const severityMap = { 1: 'Critical', 2: 'High', 3: 'Medium', 4: 'Low' }
  return {
    severity: level == null ? 'Info' : (severityMap[level] || 'Low'),
    signature: alert.signature || '',
    sourceDestination: `${ev.src_ip || '?'}:${ev.src_port || ''} → ${ev.dest_ip || '?'}:${ev.dest_port || ''}`,
    protocol: String(ev.proto || '').toUpperCase(),
    time: ev.timestamp || '',
    eventType: ev.event_type,
    category: alert.category || '',
    action: alert.action || '',
    raw: ev,
  }
}

// ── Normalize Zeek conn for dashboard ────────────────────────────────────────
function normalizeZeekConn(row) {
  const timestamp = Number.parseFloat(row.ts)
  const date = new Date(timestamp * 1000)
  const ts = Number.isFinite(timestamp) && Number.isFinite(date.getTime())
    ? date.toISOString()
    : ''
  return {
    severity: 'Info',
    signature: `${row.service || 'conn'} ${row.proto || ''}`.trim(),
    sourceDestination: `${row['id.orig_h'] || '?'}:${row['id.orig_p'] || ''} → ${row['id.resp_h'] || '?'}:${row['id.resp_p'] || ''}`,
    protocol: String(row.proto || '').toUpperCase(),
    time: ts,
    duration: row.duration,
    bytes: row.orig_bytes,
    state: row.conn_state,
    raw: row,
  }
}

// ── Route handler ─────────────────────────────────────────────────────────────
async function handle(req, res) {
  const url = new URL(req.url, `http://localhost:${PORT}`)
  const headers = {
    'content-type': 'application/json',
    'cache-control': 'no-store',
    'access-control-allow-origin': CORS_ORIGIN,
    'access-control-allow-headers': 'content-type, authorization, x-api-key',
    'access-control-allow-methods': 'GET,POST,OPTIONS',
  }

  if (req.method === 'OPTIONS') {
    res.writeHead(204, headers)
    res.end()
    return
  }

  if (!authorized(req)) {
    res.writeHead(401, headers)
    res.end(JSON.stringify({ error: 'bridge_authentication_required' }))
    return
  }

  const send = (status, body) => {
    res.writeHead(status, headers)
    res.end(JSON.stringify(body))
  }

  try {
    // ── Health check ──────────────────────────────────────────────────────
    if (url.pathname === '/health') {
      let suricataOk = false
      let zeekOk = false
      try { statSync(SURICATA_EVE); suricataOk = true } catch { }
      try { statSync(`${ZEEK_LOG_DIR}/conn.log`); zeekOk = true } catch { }
      return send(200, {
        status: 'ok',
        suricata: suricataOk ? 'Connected' : 'Log file not accessible',
        zeek: zeekOk ? 'Connected' : 'Log file not accessible',
        paths: { suricata: SURICATA_EVE, zeek: ZEEK_LOG_DIR },
      })
    }

    // ── Suricata: all recent events (alerts + flows + dns etc) ────────────
    if (url.pathname === '/alerts') {
      const limit = Number(url.searchParams.get('limit') || DEFAULT_PAGE_SIZE)
      const offset = Number(url.searchParams.get('offset') || 0)
      const type = url.searchParams.get('type') || null // alert, flow, dns, http
      const page = await getSuricataPage(type ? { type } : {}, { offset, limit })
      return send(200, { ...page, items: page.items.map(normalizeSuricataAlert), source: 'suricata' })
    }

    // ── Suricata: only IDS alerts ─────────────────────────────────────────
    if (url.pathname === '/alerts/ids') {
      const q = String(url.searchParams.get('q') || '').trim().toLowerCase()
      if (q) {
        const offset = Math.max(0, Number(url.searchParams.get('offset') || 0))
        const limit = Math.max(1, Math.min(MAX_PAGE_SIZE, Number(url.searchParams.get('limit') || DEFAULT_PAGE_SIZE)))
        const all = await getSuricataEvents({ type: 'alert' })
        const filtered = all.filter((ev) => [ev.alert?.signature, ev.alert?.category, ev.src_ip, ev.dest_ip, ev.dest_port, ev.proto, ev.event_type].join(' ').toLowerCase().includes(q))
        return send(200, { items: filtered.slice(offset, offset + limit).map(normalizeSuricataAlert), total: filtered.length, offset, limit, hasMore: offset + limit < filtered.length, source: 'suricata-ids' })
      }
      const page = await getSuricataPage({ type: 'alert' }, {
        offset: url.searchParams.get('offset') || 0,
        limit: url.searchParams.get('limit') || DEFAULT_PAGE_SIZE,
      })
      return send(200, { ...page, items: page.items.map(normalizeSuricataAlert), source: 'suricata-ids' })
    }

    // ── Suricata: raw stats ───────────────────────────────────────────────
    if (url.pathname === '/alerts/stats') {
      const events = await getSuricataEvents({})
      const byType = {}
      const bySeverity = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 }
      for (const ev of events) {
        byType[ev.event_type] = (byType[ev.event_type] || 0) + 1
        const norm = normalizeSuricataAlert(ev)
        bySeverity[norm.severity] = (bySeverity[norm.severity] || 0) + 1
      }
      return send(200, { total: events.length, byType, bySeverity, source: 'suricata' })
    }

    // ── Zeek: connections ─────────────────────────────────────────────────
    if (url.pathname === '/events' || url.pathname === '/events/conn') {
      const page = await parseZeekPage('conn.log', {
        offset: url.searchParams.get('offset') || 0,
        limit: url.searchParams.get('limit') || DEFAULT_PAGE_SIZE,
        q: url.searchParams.get('q') || '',
      })
      return send(200, { ...page, items: page.items.map(normalizeZeekConn), source: 'zeek-conn' })
    }

    // ── Zeek: DNS ─────────────────────────────────────────────────────────
    if (url.pathname === '/events/dns') {
      const page = await parseZeekPage('dns.log', {
        offset: url.searchParams.get('offset') || 0,
        limit: url.searchParams.get('limit') || DEFAULT_PAGE_SIZE,
        q: url.searchParams.get('q') || '',
      })
      return send(200, { ...page, source: 'zeek-dns' })
    }

    // ── Zeek: HTTP ────────────────────────────────────────────────────────
    if (url.pathname === '/events/http') {
      const rows = await parseZeekLog('http.log')
      return send(200, { items: rows.slice(0, MAX_EVENTS), source: 'zeek-http' })
    }

    // ── Zeek: SSL/TLS ─────────────────────────────────────────────────────
    if (url.pathname === '/events/ssl') {
      const rows = await parseZeekLog('ssl.log')
      return send(200, { items: rows.slice(0, MAX_EVENTS), source: 'zeek-ssl' })
    }

    // ── Zeek: Weird (anomalies) ───────────────────────────────────────────
    if (url.pathname === '/events/weird') {
      const rows = await parseZeekLog('weird.log')
      return send(200, { items: rows.slice(0, MAX_EVENTS), source: 'zeek-weird' })
    }

    // ── Combined: dashboard NetworkView format ────────────────────────────
    if (url.pathname === '/combined') {
      const [suricata, zeekConn, zeekDns] = await Promise.all([
        getSuricataEvents({ type: 'alert' }),
        parseZeekLog('conn.log'),
        parseZeekLog('dns.log'),
      ])
      return send(200, {
        suricata: suricata.slice(0, MAX_EVENTS).map(normalizeSuricataAlert),
        zeek: {
          conn: zeekConn.slice(0, MAX_EVENTS).map(normalizeZeekConn),
          dns: zeekDns.slice(0, MAX_EVENTS),
        },
        total: {
          suricataAlerts: suricata.length,
          zeekConns: zeekConn.length,
          zeekDns: zeekDns.length,
        }
      })
    }

    return send(404, { error: 'not_found' })
  } catch (err) {
    console.error('Bridge error:', err.message)
    return send(500, { error: err.message })
  }
}

const server = createServer(handle)
server.listen(PORT, HOST, () => {
  console.log(`XDR bridge running on http://${HOST}:${PORT}`)
  console.log(`Suricata EVE: ${SURICATA_EVE}`)
  console.log(`Zeek logs:    ${ZEEK_LOG_DIR}`)
  console.log(`Endpoints:`)
  console.log(`  GET /health           — connector status`)
  console.log(`  GET /alerts           — Suricata all events`)
  console.log(`  GET /alerts/ids       — Suricata IDS alerts only`)
  console.log(`  GET /alerts/stats     — Suricata stats`)
  console.log(`  GET /events           — Zeek conn.log`)
  console.log(`  GET /events/dns       — Zeek dns.log`)
  console.log(`  GET /events/http      — Zeek http.log`)
  console.log(`  GET /events/ssl       — Zeek ssl.log`)
  console.log(`  GET /events/weird     — Zeek anomalies`)
  console.log(`  GET /combined         — Both sources merged`)
})

process.once('SIGTERM', () => server.close())
process.once('SIGINT', () => server.close())
