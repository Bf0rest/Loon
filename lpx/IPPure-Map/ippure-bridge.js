// IPPure Map Loon Bridge Script
// Strictly allowlisted to my.ippure.com, 1.1.1.1/cdn-cgi/trace, and stat.ripe.net.

// ─── Constants & Allowlist ───────────────────────────────────────────────────
const BRIDGE_ID = 'ippure-map-lpx'
const BRIDGE_VER = '1.0.0-alpha.1'
const SCORE_URL = 'https://my.ippure.com/v1/info'
const TRACE_URL = 'https://1.1.1.1/cdn-cgi/trace'
const ASN_URL = 'https://stat.ripe.net/data/as-overview/data.json?resource=AS'
const SCORE_TIMEOUT_MS = 6000
const TRACE_TIMEOUT_MS = 3000
const ASN_TIMEOUT_MS = 3500
const MAX_GROUP_LEN = 128

// ─── Config & Policy Resolution ──────────────────────────────────────────────
function decode(v) {
  if (typeof v !== 'string') return v === undefined || v === null ? '' : v
  const s = v.trim()
  if (!s || s === 'null' || s === 'undefined') return ''
  if (s[0] === '"' || s[0] === '[' || s[0] === '{') {
    try {
      return decode(JSON.parse(s))
    } catch (e) {
      return s
    }
  }
  return s
}

function readConfig() {
  try {
    const c = decode($config.getConfig())
    return c && typeof c === 'object' ? c : {}
  } catch (e) {
    return {}
  }
}

function nameOf(x) {
  return typeof x === 'string' ? x : x && typeof x.name === 'string' ? x.name : ''
}

function groupNames(conf) {
  if (Array.isArray(conf.all_policy_groups)) return conf.all_policy_groups.map(nameOf).filter(Boolean)
  return Object.keys(conf.policy_select || {})
}

function selectedOf(name, conf) {
  let v = ''
  try {
    v = nameOf(decode($config.getSelectedPolicy(name)))
  } catch (e) {}
  if (!v && conf.policy_select) v = nameOf(conf.policy_select[name])
  if (!v && typeof $config.getPolicy === 'function') {
    try {
      v = nameOf(decode($config.getPolicy(name)))
    } catch (e) {}
  }
  return v || ''
}

function flowModeFromConf(conf) {
  const m = Number(conf.running_model)
  if (m === 0) return 'direct'
  if (m === 1) return 'rule'
  if (m === 2) return 'proxy'
  return ''
}

function stripKey(s) {
  return String(s || '').replace(/[^a-zA-Z0-9\u4e00-\u9fff]/g, '')
}

function sanitizeGroup(rawGroup) {
  return String(rawGroup || '')
    .replace(/[\r\n\t]/g, ' ')
    .trim()
    .slice(0, MAX_GROUP_LEN)
}

function isBuiltin(n) {
  return /^(DIRECT|REJECT)/i.test(String(n || '').trim())
}

function resolveGroupChain(conf, rawGroup) {
  const names = groupNames(conf)
  const set = new Set(names)
  const wanted = sanitizeGroup(rawGroup)
  if (!wanted || wanted.toUpperCase() === 'DIRECT') {
    return { matchedGroup: wanted || 'DIRECT', targetNode: 'DIRECT', resolvedNode: '直连' }
  }
  if (/^REJECT/i.test(wanted)) {
    return { matchedGroup: wanted, targetNode: wanted, resolvedNode: '拒绝' }
  }

  let matchedGroup = wanted
  if (!set.has(matchedGroup)) {
    const key = stripKey(wanted)
    const aliases = key ? names.filter(n => stripKey(n) === key) : []
    if (aliases.length === 1) matchedGroup = aliases[0]
  }

  if (!set.has(matchedGroup)) {
    return { matchedGroup: wanted, targetNode: wanted, resolvedNode: wanted }
  }

  let cur = matchedGroup
  const seen = new Set()
  for (let i = 0; i < 8 && set.has(cur); i++) {
    if (seen.has(cur)) return { matchedGroup, targetNode: matchedGroup, resolvedNode: '循环引用' }
    seen.add(cur)
    const next = selectedOf(cur, conf)
    if (!next) return { matchedGroup, targetNode: matchedGroup, resolvedNode: '未选择' }
    cur = next
  }

  let resolvedNode = cur
  if (cur.toUpperCase() === 'DIRECT') resolvedNode = '直连'
  else if (/^REJECT/i.test(cur)) resolvedNode = '拒绝'
  else if (['PROXY', '—', 'FINAL', 'DEFAULT'].includes(cur)) resolvedNode = '未选择'
  else if (/^https?:\/\//i.test(cur)) resolvedNode = '代理节点'

  return { matchedGroup, targetNode: matchedGroup, resolvedNode }
}

// ─── Request & Response Helpers ──────────────────────────────────────────────
function parseQuery(url) {
  const out = {}
  const qIdx = String(url || '').indexOf('?')
  if (qIdx < 0) return out
  const raw = String(url).slice(qIdx + 1).split('#')[0]
  for (const part of raw.split('&')) {
    if (!part) continue
    const eq = part.indexOf('=')
    const k = eq >= 0 ? part.slice(0, eq) : part
    const v = eq >= 0 ? part.slice(eq + 1) : ''
    try {
      out[decodeURIComponent(k.replace(/\+/g, ' '))] = decodeURIComponent(v.replace(/\+/g, ' '))
    } catch (e) {
      out[k] = v
    }
  }
  return out
}

function respond(status, obj) {
  $done({
    response: {
      status,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store'
      },
      body: JSON.stringify(obj)
    }
  })
}

// ─── Route Handlers ──────────────────────────────────────────────────────────
function handleGroups() {
  const conf = readConfig()
  const names = groupNames(conf)
  const set = new Set(names)
  const selMap = {}
  for (const n of names) selMap[n] = selectedOf(n, conf)
  const leafOf = name => {
    let cur = name
    const seen = new Set()
    for (let i = 0; i < 8 && set.has(cur) && selMap[cur] && !seen.has(cur); i++) {
      seen.add(cur)
      cur = selMap[cur]
    }
    if (isBuiltin(cur)) return cur.toUpperCase() === 'DIRECT' ? '直连' : '拒绝'
    return cur
  }
  const groups = names.map(name => ({
    name,
    selected: selMap[name] || '',
    leaf: leafOf(name)
  }))
  respond(200, {
    bridge: BRIDGE_ID,
    version: BRIDGE_VER,
    flowMode: flowModeFromConf(conf),
    groups
  })
}

function handleProbe(q) {
  const conf = readConfig()
  const info = resolveGroupChain(conf, q.group)
  const flowMode = flowModeFromConf(conf)
  const t0 = Date.now()
  let retry = 0

  function finish(payload) {
    respond(200, {
      bridge: BRIDGE_ID,
      version: BRIDGE_VER,
      group: info.matchedGroup,
      resolvedNode: info.resolvedNode,
      flowMode,
      ...payload
    })
  }

  function fallback(base) {
    $httpClient.get(
      {
        url: TRACE_URL,
        node: info.targetNode,
        timeout: TRACE_TIMEOUT_MS,
        'auto-redirect': false,
        headers: { Accept: 'text/plain' }
      },
      (fe, fr, fb) => {
        finish({
          ...base,
          fbStatus: (fr && fr.status) || 0,
          fbText: typeof fb === 'string' ? fb : '',
          fbErr: fe ? String(fe).slice(0, 120) : ''
        })
      }
    )
  }

  function run(attempt) {
    $httpClient.get(
      {
        url: SCORE_URL,
        node: info.targetNode,
        timeout: SCORE_TIMEOUT_MS,
        headers: { Accept: 'application/json' }
      },
      (e, r, b) => {
        const status = (r && r.status) || 0
        const err = e ? String(e).slice(0, 120) : ''
        if (!e && status === 200 && typeof b === 'string') {
          finish({
            ok: true,
            status,
            ms: Date.now() - t0,
            retry,
            err: '',
            body: b,
            fbStatus: 0,
            fbText: '',
            fbErr: ''
          })
          return
        }
        if (attempt === 0 && status === 0 && !/timed?\s*out|abort/i.test(err)) {
          retry = 1
          run(1)
          return
        }
        fallback({
          ok: false,
          status,
          ms: Date.now() - t0,
          retry,
          err,
          body: ''
        })
      }
    )
  }

  run(0)
}

function handleAsn(q) {
  const digits = String(q.id || '').trim().replace(/^as\s*/i, '')
  if (!/^\d{1,10}$/.test(digits)) {
    respond(400, { bridge: BRIDGE_ID, ok: false, holder: '', err: 'invalid asn' })
    return
  }
  const conf = readConfig()
  const info = resolveGroupChain(conf, q.group)
  $httpClient.get(
    {
      url: ASN_URL + digits,
      node: info.targetNode,
      timeout: ASN_TIMEOUT_MS,
      headers: { Accept: 'application/json' }
    },
    (e, r, b) => {
      const status = (r && r.status) || 0
      let holder = ''
      if (!e && status === 200 && typeof b === 'string') {
        try {
          const parsed = JSON.parse(b)
          if (parsed && parsed.data && parsed.data.holder) holder = String(parsed.data.holder)
        } catch (err) {}
      }
      respond(200, {
        bridge: BRIDGE_ID,
        ok: Boolean(holder),
        holder
      })
    }
  )
}

// ─── Entry Point ─────────────────────────────────────────────────────────────
const isRequest = typeof $request !== 'undefined' && $request && $request.url
if (!isRequest) {
  $done()
} else {
  try {
    const url = String($request.url)
    const path = url.replace(/^https?:\/\/[^/]+/i, '').split(/[?#]/)[0].replace(/\/+$/, '').toLowerCase()
    const q = parseQuery(url)
    if (path === '/ippure-map/groups') handleGroups()
    else if (path === '/ippure-map/asn') handleAsn(q)
    else if (path === '/ippure-map/probe') handleProbe(q)
    else respond(404, { bridge: BRIDGE_ID, error: 'not found' })
  } catch (e) {
    respond(500, { bridge: BRIDGE_ID, error: String((e && e.message) || e).slice(0, 120) })
  }
}
