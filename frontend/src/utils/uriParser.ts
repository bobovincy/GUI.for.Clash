import { parse } from 'yaml'

const normalizeBase64 = (str: string): string => {
  const normalized = str.trim().replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/')
  const padding = (4 - (normalized.length % 4)) % 4
  return normalized + '='.repeat(padding)
}

const IPV4_RE = /^((25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(25[0-5]|2[0-4]\d|[01]?\d\d?)$/

export const SUPPORTED_URI_SCHEMES = [
  'ss',
  'ssr',
  'vmess',
  'vless',
  'trojan',
  'hysteria',
  'hysteria2',
  'hy2',
  'tuic',
  'anytls',
  'socks5',
  'socks',
  'http',
  'https',
] as const

const SCHEME_REGEX = new RegExp('^(' + SUPPORTED_URI_SCHEMES.join('|') + ')://', 'i')

export const isShareUri = (line: string): boolean => {
  return SCHEME_REGEX.test(line.trim())
}

export const isIpHost = (host: string): boolean => {
  if (!host) return false
  const cleaned = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host
  return IPV4_RE.test(cleaned) || (/^[0-9a-fA-F:.]+$/.test(cleaned) && cleaned.includes(':'))
}

const decodeBase64Utf8 = (input: string): string => {
  const normalized = normalizeBase64(input)
  const binary = atob(normalized)
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0))
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
}

const safeDecode = (str: string): string => {
  try {
    return decodeURIComponent(str)
  } catch {
    return str
  }
}

const parseBool = (val: string | null | undefined): boolean | undefined => {
  if (val === null || val === undefined || val === '') return undefined
  const lower = val.trim().toLowerCase()
  if (lower === '1' || lower === 'true' || lower === 'yes') return true
  if (lower === '0' || lower === 'false' || lower === 'no') return false
  return undefined
}

const parseAlpn = (val: string | null | undefined): string[] | undefined => {
  if (!val) return undefined
  const list = safeDecode(val)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
  return list.length > 0 ? list : undefined
}

const splitHostPort = (authority: string): { host: string; port: number } | null => {
  const trimmed = authority.trim()
  if (!trimmed) return null
  if (trimmed.startsWith('[')) {
    const endBracket = trimmed.indexOf(']')
    if (endBracket === -1) return null
    const host = trimmed.slice(1, endBracket)
    const rest = trimmed.slice(endBracket + 1)
    if (!rest.startsWith(':')) return null
    const port = Number(rest.slice(1))
    if (!host || !Number.isInteger(port) || port <= 0 || port > 65535) return null
    return { host, port }
  }
  const lastColon = trimmed.lastIndexOf(':')
  if (lastColon === -1) return null
  const host = trimmed.slice(0, lastColon)
  const port = Number(trimmed.slice(lastColon + 1))
  if (!host || !Number.isInteger(port) || port <= 0 || port > 65535) return null
  return { host, port }
}

const parseStandardUrl = (uri: string): URL | null => {
  try {
    return new URL(uri)
  } catch {
    return null
  }
}

const getFragmentName = (rawUri: string, fallback: string): string => {
  const hashIdx = rawUri.indexOf('#')
  if (hashIdx === -1) return fallback
  const decoded = safeDecode(rawUri.slice(hashIdx + 1)).trim()
  return decoded || fallback
}

const parseSkipCertVerify = (params: URLSearchParams): boolean | undefined => {
  return (
    parseBool(params.get('allowInsecure')) ??
    parseBool(params.get('insecure')) ??
    parseBool(params.get('skip-cert-verify'))
  )
}

const parseSsPlugin = (pluginParam: string): { plugin?: string; 'plugin-opts'?: Record<string, any> } => {
  const decoded = safeDecode(pluginParam)
  const parts = decoded.split(';').filter(Boolean)
  if (parts.length === 0) return {}
  const pluginName = parts[0]!.trim()
  const opts: Record<string, string | boolean> = {}
  for (let i = 1; i < parts.length; i++) {
    const part = parts[i]!
    const eqIdx = part.indexOf('=')
    if (eqIdx === -1) {
      opts[part.trim()] = true
    } else {
      opts[part.slice(0, eqIdx).trim()] = part.slice(eqIdx + 1).trim()
    }
  }

  if (pluginName === 'simple-obfs' || pluginName === 'obfs-local' || pluginName === 'obfs') {
    const pluginOpts: Record<string, any> = {}
    if (opts.obfs) pluginOpts.mode = opts.obfs
    if (opts.mode) pluginOpts.mode = opts.mode
    if (opts['obfs-host']) pluginOpts.host = opts['obfs-host']
    if (opts.host) pluginOpts.host = opts.host
    return { plugin: 'obfs', 'plugin-opts': pluginOpts }
  }

  if (pluginName === 'v2ray-plugin') {
    const pluginOpts: Record<string, any> = {
      mode: opts.mode || 'websocket',
    }
    if (opts.tls) pluginOpts.tls = true
    if (opts.host) pluginOpts.host = opts.host
    if (opts.path) pluginOpts.path = opts.path
    if (opts.mux !== undefined) pluginOpts.mux = opts.mux === true || opts.mux === 'true' || opts.mux === '1'
    if (opts['skip-cert-verify']) pluginOpts['skip-cert-verify'] = true
    return { plugin: 'v2ray-plugin', 'plugin-opts': pluginOpts }
  }

  if (pluginName === 'shadow-tls') {
    const pluginOpts: Record<string, any> = {}
    if (opts.host) pluginOpts.host = opts.host
    if (opts.password) pluginOpts.password = opts.password
    if (opts.version) pluginOpts.version = Number(opts.version) || opts.version
    return { plugin: 'shadow-tls', 'plugin-opts': pluginOpts }
  }

  return { plugin: pluginName, ...(Object.keys(opts).length ? { 'plugin-opts': opts } : {}) }
}

const parseSs = (uri: string): Record<string, any> | null => {
  const hashIdx = uri.indexOf('#')
  const nameFromHash = hashIdx !== -1 ? safeDecode(uri.slice(hashIdx + 1)).trim() : ''
  let main = (hashIdx !== -1 ? uri.slice(0, hashIdx) : uri).slice('ss://'.length).trim()
  if (!main) return null

  let queryStr = ''
  const qIdx = main.indexOf('?')
  if (qIdx !== -1) {
    queryStr = main.slice(qIdx + 1)
    main = main.slice(0, qIdx)
  }

  let method = ''
  let password = ''
  let server = ''
  let port = 0

  const atIdx = main.lastIndexOf('@')
  if (atIdx !== -1) {
    // SIP002: userinfo@host:port
    const userInfoRaw = main.slice(0, atIdx)
    const hostPortStr = main.slice(atIdx + 1).replace(/\/+$/, '')
    const hp = splitHostPort(hostPortStr)
    if (!hp) return null
    server = hp.host
    port = hp.port

    let decodedUserInfo = safeDecode(userInfoRaw)
    if (!decodedUserInfo.includes(':')) {
      try {
        decodedUserInfo = decodeBase64Utf8(userInfoRaw)
      } catch {
        return null
      }
    }
    const colonIdx = decodedUserInfo.indexOf(':')
    if (colonIdx === -1) return null
    method = decodedUserInfo.slice(0, colonIdx)
    password = decodedUserInfo.slice(colonIdx + 1)
  } else {
    // Legacy: ss://base64(method:password@host:port)
    let decoded = ''
    try {
      decoded = decodeBase64Utf8(main)
    } catch {
      return null
    }
    const innerQ = decoded.indexOf('?')
    if (innerQ !== -1) {
      if (!queryStr) queryStr = decoded.slice(innerQ + 1)
      decoded = decoded.slice(0, innerQ)
    }
    const innerAt = decoded.lastIndexOf('@')
    if (innerAt === -1) return null
    const creds = decoded.slice(0, innerAt)
    const hp = splitHostPort(decoded.slice(innerAt + 1))
    if (!hp) return null
    const colonIdx = creds.indexOf(':')
    if (colonIdx === -1) return null
    method = creds.slice(0, colonIdx)
    password = creds.slice(colonIdx + 1)
    server = hp.host
    port = hp.port
  }

  if (!method || !server || !port) return null

  const proxy: Record<string, any> = {
    name: nameFromHash || `ss-${server}:${port}`,
    type: 'ss',
    server,
    port,
    cipher: method,
    password,
    udp: true,
  }

  if (queryStr) {
    const params = new URLSearchParams(queryStr)
    const pluginParam = params.get('plugin')
    if (pluginParam) {
      Object.assign(proxy, parseSsPlugin(pluginParam))
    }
    const udp = parseBool(params.get('udp'))
    if (udp !== undefined) proxy.udp = udp
  }

  return proxy
}

const parseSsr = (uri: string): Record<string, any> | null => {
  const raw = uri.slice('ssr://'.length).trim()
  if (!raw) return null
  let decoded = ''
  try {
    decoded = decodeBase64Utf8(raw)
  } catch {
    return null
  }

  const [mainPart, queryPart = ''] = decoded.split('/?')
  if (!mainPart) return null

  const parts = mainPart.split(':')
  if (parts.length < 6) return null

  const passwordB64 = parts.pop()!
  const obfs = parts.pop()!
  const cipher = parts.pop()!
  const protocol = parts.pop()!
  const port = Number(parts.pop()!)
  const server = parts.join(':')

  if (!server || !Number.isInteger(port) || port <= 0 || port > 65535) return null

  let password = ''
  try {
    password = decodeBase64Utf8(passwordB64)
  } catch {
    password = passwordB64
  }

  const params = new URLSearchParams(queryPart)
  const decodeParam = (key: string): string => {
    const v = params.get(key)
    if (!v) return ''
    try {
      return decodeBase64Utf8(v)
    } catch {
      return v
    }
  }

  const remarks = decodeParam('remarks').trim()
  const obfsParam = decodeParam('obfsparam')
  const protoParam = decodeParam('protoparam')

  const proxy: Record<string, any> = {
    name: remarks || `ssr-${server}:${port}`,
    type: 'ssr',
    server,
    port,
    cipher,
    password,
    protocol,
    obfs,
    udp: true,
  }
  if (obfsParam) proxy['obfs-param'] = obfsParam
  if (protoParam) proxy['protocol-param'] = protoParam

  return proxy
}

const parseVmess = (uri: string): Record<string, any> | null => {
  const raw = uri.slice('vmess://'.length).trim()
  if (!raw) return null
  let jsonStr = ''
  try {
    jsonStr = decodeBase64Utf8(raw)
  } catch {
    return null
  }

  let data: Record<string, any>
  try {
    data = JSON.parse(jsonStr)
  } catch {
    return null
  }

  const server = String(data.add || '').trim()
  const port = Number(data.port)
  const uuid = String(data.id || '').trim()
  if (!server || !Number.isInteger(port) || port <= 0 || port > 65535 || !uuid) return null

  const proxy: Record<string, any> = {
    name: String(data.ps || '').trim() || `vmess-${server}:${port}`,
    type: 'vmess',
    server,
    port,
    uuid,
    alterId: Number(data.aid ?? 0) || 0,
    cipher: String(data.scy || data.security || 'auto'),
    udp: true,
  }

  const isTls = data.tls === 'tls' || data.tls === true || data.tls === 1 || data.tls === '1'
  if (isTls) {
    proxy.tls = true
    // Mihomo uses 'servername' for vmess (NOT 'sni')
    const servername = String(data.sni || data.servername || data.host || '').trim()
    if (servername) {
      proxy.servername = servername
    } else if (!isIpHost(server)) {
      proxy.servername = server
    }
    if (data.fp) proxy['client-fingerprint'] = String(data.fp).trim()
    const alpn = Array.isArray(data.alpn)
      ? data.alpn.map((s: any) => String(s).trim()).filter(Boolean)
      : parseAlpn(data.alpn ? String(data.alpn) : undefined)
    if (alpn && alpn.length > 0) proxy.alpn = alpn
    const skipVerify =
      parseBool(data.allowInsecure !== undefined ? String(data.allowInsecure) : undefined) ??
      parseBool(data.insecure !== undefined ? String(data.insecure) : undefined) ??
      parseBool(data['skip-cert-verify'] !== undefined ? String(data['skip-cert-verify']) : undefined)
    if (skipVerify !== undefined) proxy['skip-cert-verify'] = skipVerify
  }

  const net = String(data.net || 'tcp').toLowerCase()
  const host = String(data.host || '').trim()
  const path = String(data.path || '').trim()

  if (net === 'ws' || net === 'httpupgrade') {
    proxy.network = 'ws'
    const wsOpts: Record<string, any> = {}
    if (path) wsOpts.path = path
    if (host) wsOpts.headers = { Host: host }
    if (net === 'httpupgrade') wsOpts['v2ray-http-upgrade'] = true
    if (Object.keys(wsOpts).length > 0) proxy['ws-opts'] = wsOpts
  } else if (net === 'grpc') {
    proxy.network = 'grpc'
    if (path) {
      proxy['grpc-opts'] = { 'grpc-service-name': path }
    }
  } else if (net === 'h2') {
    proxy.network = 'h2'
    const h2Opts: Record<string, any> = {}
    if (host) h2Opts.host = host.split(',').map((s) => s.trim()).filter(Boolean)
    if (path) h2Opts.path = path
    if (Object.keys(h2Opts).length > 0) proxy['h2-opts'] = h2Opts
  } else if (net === 'http' || (net === 'tcp' && String(data.type || '').toLowerCase() === 'http')) {
    proxy.network = 'http'
    const httpOpts: Record<string, any> = {}
    if (path) httpOpts.path = [path]
    if (host) httpOpts.headers = { Host: host.split(',').map((s) => s.trim()).filter(Boolean) }
    if (Object.keys(httpOpts).length > 0) proxy['http-opts'] = httpOpts
  }

  return proxy
}

const parseVless = (uri: string): Record<string, any> | null => {
  const url = parseStandardUrl(uri)
  if (!url) return null

  const server = url.hostname.replace(/^\[|\]$/g, '')
  const port = Number(url.port || 443)
  const uuid = safeDecode(url.username)
  if (!server || !Number.isInteger(port) || port <= 0 || port > 65535 || !uuid) return null

  const params = url.searchParams
  const name = getFragmentName(uri, `vless-${server}:${port}`)

  const proxy: Record<string, any> = {
    name,
    type: 'vless',
    server,
    port,
    uuid,
    udp: true,
  }

  const flow = params.get('flow')
  if (flow) proxy.flow = safeDecode(flow)

  const packetEncoding = params.get('packetEncoding') || params.get('packet-encoding')
  if (packetEncoding) proxy['packet-encoding'] = packetEncoding

  const security = (params.get('security') || '').toLowerCase()
  const sni = safeDecode(params.get('sni') || params.get('peer') || params.get('servername') || '').trim()
  const fp = safeDecode(params.get('fp') || params.get('client-fingerprint') || '').trim()
  const alpn = parseAlpn(params.get('alpn'))
  const skipVerify = parseSkipCertVerify(params)
  const host = safeDecode(params.get('host') || '').trim()
  const path = safeDecode(params.get('path') || '').trim()

  if (security === 'tls') {
    proxy.tls = true
    // Mihomo uses 'servername' for vless (NOT 'sni')
    if (sni) {
      proxy.servername = sni
    } else if (host) {
      proxy.servername = host
    } else if (!isIpHost(server)) {
      proxy.servername = server
    }
    if (fp) proxy['client-fingerprint'] = fp
    if (alpn) proxy.alpn = alpn
    if (skipVerify !== undefined) proxy['skip-cert-verify'] = skipVerify
  } else if (security === 'reality') {
    proxy.tls = true
    if (sni) {
      proxy.servername = sni
    } else if (!isIpHost(server)) {
      proxy.servername = server
    }
    proxy['client-fingerprint'] = fp || 'chrome'
    const pbk = safeDecode(params.get('pbk') || params.get('public-key') || '').trim()
    const sid = safeDecode(params.get('sid') || params.get('short-id') || '').trim()
    const realityOpts: Record<string, any> = {}
    if (pbk) realityOpts['public-key'] = pbk
    if (sid) realityOpts['short-id'] = sid
    if (Object.keys(realityOpts).length > 0) {
      proxy['reality-opts'] = realityOpts
    }
    if (skipVerify !== undefined) proxy['skip-cert-verify'] = skipVerify
  } else {
    proxy.tls = false
  }

  const net = (params.get('type') || 'tcp').toLowerCase()
  if (net === 'ws' || net === 'httpupgrade') {
    proxy.network = 'ws'
    const wsOpts: Record<string, any> = {}
    if (path) wsOpts.path = path
    if (host) wsOpts.headers = { Host: host }
    if (net === 'httpupgrade') wsOpts['v2ray-http-upgrade'] = true
    if (Object.keys(wsOpts).length > 0) proxy['ws-opts'] = wsOpts
  } else if (net === 'grpc') {
    proxy.network = 'grpc'
    const serviceName = safeDecode(params.get('serviceName') || params.get('service-name') || path).trim()
    if (serviceName) {
      proxy['grpc-opts'] = { 'grpc-service-name': serviceName }
    }
  } else if (net === 'h2') {
    proxy.network = 'h2'
    const h2Opts: Record<string, any> = {}
    if (host) h2Opts.host = host.split(',').map((s) => s.trim()).filter(Boolean)
    if (path) h2Opts.path = path
    if (Object.keys(h2Opts).length > 0) proxy['h2-opts'] = h2Opts
  } else if (net === 'xhttp' || net === 'splithttp') {
    proxy.network = 'xhttp'
    const xhttpOpts: Record<string, any> = {}
    if (path) xhttpOpts.path = path
    if (host) xhttpOpts.host = host
    const mode = params.get('mode')
    if (mode) xhttpOpts.mode = mode
    if (Object.keys(xhttpOpts).length > 0) proxy['xhttp-opts'] = xhttpOpts
  } else if (net === 'http') {
    proxy.network = 'http'
    const httpOpts: Record<string, any> = {}
    if (path) httpOpts.path = [path]
    if (host) httpOpts.headers = { Host: host.split(',').map((s) => s.trim()).filter(Boolean) }
    if (Object.keys(httpOpts).length > 0) proxy['http-opts'] = httpOpts
  }

  return proxy
}

const parseTrojan = (uri: string): Record<string, any> | null => {
  const url = parseStandardUrl(uri)
  if (!url) return null

  const server = url.hostname.replace(/^\[|\]$/g, '')
  const port = Number(url.port || 443)
  const password = safeDecode(url.username)
  if (!server || !Number.isInteger(port) || port <= 0 || port > 65535 || !password) return null

  const params = url.searchParams
  const name = getFragmentName(uri, `trojan-${server}:${port}`)

  const proxy: Record<string, any> = {
    name,
    type: 'trojan',
    server,
    port,
    password,
    udp: true,
  }

  // Mihomo uses 'sni' for trojan (NOT 'servername')
  const sni = safeDecode(params.get('sni') || params.get('peer') || params.get('servername') || '').trim()
  if (sni) {
    proxy.sni = sni
  } else if (!isIpHost(server)) {
    proxy.sni = server
  }

  const fp = safeDecode(params.get('fp') || params.get('client-fingerprint') || '').trim()
  if (fp) proxy['client-fingerprint'] = fp

  const alpn = parseAlpn(params.get('alpn'))
  if (alpn) proxy.alpn = alpn

  const skipVerify = parseSkipCertVerify(params)
  if (skipVerify !== undefined) proxy['skip-cert-verify'] = skipVerify

  const security = (params.get('security') || '').toLowerCase()
  if (security === 'reality') {
    const pbk = safeDecode(params.get('pbk') || params.get('public-key') || '').trim()
    const sid = safeDecode(params.get('sid') || params.get('short-id') || '').trim()
    const realityOpts: Record<string, any> = {}
    if (pbk) realityOpts['public-key'] = pbk
    if (sid) realityOpts['short-id'] = sid
    if (Object.keys(realityOpts).length > 0) proxy['reality-opts'] = realityOpts
    if (!proxy['client-fingerprint']) proxy['client-fingerprint'] = 'chrome'
  }

  const net = (params.get('type') || 'tcp').toLowerCase()
  const host = safeDecode(params.get('host') || '').trim()
  const path = safeDecode(params.get('path') || '').trim()

  if (net === 'ws') {
    proxy.network = 'ws'
    const wsOpts: Record<string, any> = {}
    if (path) wsOpts.path = path
    if (host) wsOpts.headers = { Host: host }
    if (Object.keys(wsOpts).length > 0) proxy['ws-opts'] = wsOpts
  } else if (net === 'grpc') {
    proxy.network = 'grpc'
    const serviceName = safeDecode(params.get('serviceName') || params.get('service-name') || path).trim()
    if (serviceName) {
      proxy['grpc-opts'] = { 'grpc-service-name': serviceName }
    }
  }

  return proxy
}

const parseHysteria2 = (uri: string): Record<string, any> | null => {
  const normalized = uri.replace(/^hy2:\/\//i, 'hysteria2://')
  const url = parseStandardUrl(normalized)
  if (!url) return null

  const server = url.hostname.replace(/^\[|\]$/g, '')
  const port = Number(url.port || 443)
  const password = safeDecode(url.password ? `${url.username}:${url.password}` : url.username)
  if (!server || !Number.isInteger(port) || port <= 0 || port > 65535 || !password) return null

  const params = url.searchParams
  const name = getFragmentName(uri, `hy2-${server}:${port}`)

  const proxy: Record<string, any> = {
    name,
    type: 'hysteria2',
    server,
    port,
    password,
  }

  // Mihomo uses 'sni' for hysteria2 (NOT 'servername')
  const sni = safeDecode(params.get('sni') || params.get('peer') || params.get('servername') || '').trim()
  if (sni) {
    proxy.sni = sni
  } else if (!isIpHost(server)) {
    proxy.sni = server
  }

  const skipVerify = parseSkipCertVerify(params)
  if (skipVerify !== undefined) proxy['skip-cert-verify'] = skipVerify

  const obfs = safeDecode(params.get('obfs') || '').trim()
  if (obfs && obfs !== 'none') {
    proxy.obfs = obfs
    const obfsPassword = safeDecode(params.get('obfs-password') || '').trim()
    if (obfsPassword) proxy['obfs-password'] = obfsPassword
  }

  const up = params.get('up') || params.get('upmbps')
  const down = params.get('down') || params.get('downmbps')
  if (up) proxy.up = up
  if (down) proxy.down = down

  const alpn = parseAlpn(params.get('alpn'))
  if (alpn) proxy.alpn = alpn

  const mport = params.get('mport') || params.get('ports')
  if (mport) proxy.ports = mport

  return proxy
}

const parseHysteria = (uri: string): Record<string, any> | null => {
  const url = parseStandardUrl(uri)
  if (!url) return null

  const server = url.hostname.replace(/^\[|\]$/g, '')
  const port = Number(url.port || 443)
  if (!server || !Number.isInteger(port) || port <= 0 || port > 65535) return null

  const params = url.searchParams
  const name = getFragmentName(uri, `hysteria-${server}:${port}`)

  const proxy: Record<string, any> = {
    name,
    type: 'hysteria',
    server,
    port,
  }

  const auth = safeDecode(params.get('auth') || '').trim()
  if (auth) proxy['auth-str'] = auth

  const protocol = params.get('protocol')
  if (protocol) proxy.protocol = protocol

  const up = params.get('upmbps') || params.get('up')
  const down = params.get('downmbps') || params.get('down')
  if (up) proxy.up = up
  if (down) proxy.down = down

  // Mihomo uses 'sni' for hysteria
  const sni = safeDecode(params.get('peer') || params.get('sni') || params.get('servername') || '').trim()
  if (sni) {
    proxy.sni = sni
  } else if (!isIpHost(server)) {
    proxy.sni = server
  }

  const skipVerify = parseSkipCertVerify(params)
  if (skipVerify !== undefined) proxy['skip-cert-verify'] = skipVerify

  const alpn = parseAlpn(params.get('alpn'))
  if (alpn) proxy.alpn = alpn

  const obfs = safeDecode(params.get('obfs') || params.get('obfsParam') || '').trim()
  if (obfs) proxy.obfs = obfs

  return proxy
}

const parseTuic = (uri: string): Record<string, any> | null => {
  const url = parseStandardUrl(uri)
  if (!url) return null

  const server = url.hostname.replace(/^\[|\]$/g, '')
  const port = Number(url.port || 443)
  const uuid = safeDecode(url.username)
  const password = safeDecode(url.password)
  if (!server || !Number.isInteger(port) || port <= 0 || port > 65535 || !uuid) return null

  const params = url.searchParams
  const name = getFragmentName(uri, `tuic-${server}:${port}`)

  const proxy: Record<string, any> = {
    name,
    type: 'tuic',
    server,
    port,
    uuid,
    ...(password ? { password } : {}),
  }

  // Mihomo uses 'sni' for tuic (NOT 'servername')
  const sni = safeDecode(params.get('sni') || params.get('peer') || params.get('servername') || '').trim()
  if (sni) {
    proxy.sni = sni
  } else if (!isIpHost(server)) {
    proxy.sni = server
  }

  const cc = params.get('congestion_control') || params.get('congestion-controller')
  if (cc) proxy['congestion-controller'] = cc

  const udpRelayMode = params.get('udp_relay_mode') || params.get('udp-relay-mode')
  if (udpRelayMode) proxy['udp-relay-mode'] = udpRelayMode

  const alpn = parseAlpn(params.get('alpn'))
  if (alpn) proxy.alpn = alpn

  const skipVerify =
    parseBool(params.get('allow_insecure')) ?? parseSkipCertVerify(params)
  if (skipVerify !== undefined) proxy['skip-cert-verify'] = skipVerify

  const disableSni = parseBool(params.get('disable_sni') || params.get('disable-sni'))
  if (disableSni !== undefined) proxy['disable-sni'] = disableSni

  const reduceRtt = parseBool(params.get('reduce_rtt') || params.get('reduce-rtt'))
  if (reduceRtt !== undefined) proxy['reduce-rtt'] = reduceRtt

  return proxy
}

const parseAnytls = (uri: string): Record<string, any> | null => {
  const url = parseStandardUrl(uri)
  if (!url) return null

  const server = url.hostname.replace(/^\[|\]$/g, '')
  const port = Number(url.port || 443)
  const password = safeDecode(url.password ? `${url.username}:${url.password}` : url.username)
  if (!server || !Number.isInteger(port) || port <= 0 || port > 65535 || !password) return null

  const params = url.searchParams
  const name = getFragmentName(uri, `anytls-${server}:${port}`)

  const proxy: Record<string, any> = {
    name,
    type: 'anytls',
    server,
    port,
    password,
    udp: true,
  }

  // Mihomo uses 'sni' for anytls (NOT 'servername')
  const sni = safeDecode(params.get('sni') || params.get('peer') || params.get('servername') || '').trim()
  if (sni) {
    proxy.sni = sni
  } else if (!isIpHost(server)) {
    proxy.sni = server
  }

  const fp = safeDecode(params.get('fp') || params.get('client-fingerprint') || '').trim()
  if (fp) proxy['client-fingerprint'] = fp

  const alpn = parseAlpn(params.get('alpn'))
  if (alpn) proxy.alpn = alpn

  const skipVerify = parseSkipCertVerify(params)
  if (skipVerify !== undefined) proxy['skip-cert-verify'] = skipVerify

  return proxy
}

const parseSocksOrHttp = (uri: string): Record<string, any> | null => {
  const url = parseStandardUrl(uri)
  if (!url) return null

  const scheme = url.protocol.replace(/:$/, '').toLowerCase()
  const isSocks = scheme === 'socks5' || scheme === 'socks'
  const isHttps = scheme === 'https'

  const server = url.hostname.replace(/^\[|\]$/g, '')
  const port = Number(url.port || (isSocks ? 1080 : isHttps ? 443 : 80))
  if (!server || !Number.isInteger(port) || port <= 0 || port > 65535) return null

  const type = isSocks ? 'socks5' : 'http'
  const name = getFragmentName(uri, `${type}-${server}:${port}`)

  const proxy: Record<string, any> = {
    name,
    type,
    server,
    port,
    ...(isSocks ? { udp: true } : {}),
  }

  if (url.username) proxy.username = safeDecode(url.username)
  if (url.password) proxy.password = safeDecode(url.password)

  if (isHttps) {
    proxy.tls = true
    const skipVerify = parseSkipCertVerify(url.searchParams)
    if (skipVerify !== undefined) proxy['skip-cert-verify'] = skipVerify
  }

  return proxy
}

export const parseShareUri = (rawUri: string): Record<string, any> | null => {
  const uri = rawUri.trim()
  if (!uri || !isShareUri(uri)) return null

  const scheme = uri.slice(0, uri.indexOf('://')).toLowerCase()
  switch (scheme) {
    case 'ss':
      return parseSs(uri)
    case 'ssr':
      return parseSsr(uri)
    case 'vmess':
      return parseVmess(uri)
    case 'vless':
      return parseVless(uri)
    case 'trojan':
      return parseTrojan(uri)
    case 'hysteria2':
    case 'hy2':
      return parseHysteria2(uri)
    case 'hysteria':
      return parseHysteria(uri)
    case 'tuic':
      return parseTuic(uri)
    case 'anytls':
      return parseAnytls(uri)
    case 'socks5':
    case 'socks':
    case 'http':
    case 'https':
      return parseSocksOrHttp(uri)
    default:
      return null
  }
}

export const isValidProxyObject = (obj: any): obj is Record<string, any> => {
  return (
    obj !== null &&
    typeof obj === 'object' &&
    !Array.isArray(obj) &&
    typeof obj.name === 'string' &&
    obj.name.trim().length > 0 &&
    typeof obj.type === 'string' &&
    obj.type.trim().length > 0
  )
}

export const parseProxiesFromUris = (text: string): Record<string, any>[] => {
  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'))

  const proxies: Record<string, any>[] = []
  for (const line of lines) {
    if (!isShareUri(line)) continue
    const parsed = parseShareUri(line)
    if (parsed && isValidProxyObject(parsed)) {
      proxies.push(parsed)
    }
  }
  return proxies
}

const parseProxiesFromYaml = (text: string): Record<string, any>[] => {
  try {
    const parsed = parse(text)
    if (!parsed || typeof parsed !== 'object') return []

    if (Array.isArray(parsed)) {
      return parsed.filter(isValidProxyObject)
    }
    if (Array.isArray(parsed.proxies)) {
      return parsed.proxies.filter(isValidProxyObject)
    }
    if (isValidProxyObject(parsed)) {
      return [parsed]
    }
    return []
  } catch {
    return []
  }
}

export const parseProxiesInput = (input: string): Record<string, any>[] => {
  const trimmed = input.trim()
  if (!trimmed) return []

  // 1. Try plain share URI(s) first (avoids YAML mis-parsing 'scheme://...' as plain string)
  const fromUris = parseProxiesFromUris(trimmed)
  if (fromUris.length > 0) return fromUris

  // 2. Try YAML (Clash proxies: list, YAML array, or single proxy object)
  const fromYaml = parseProxiesFromYaml(trimmed)
  if (fromYaml.length > 0) return fromYaml

  // 3. Try base64-decoded content (could be URI list or YAML)
  try {
    const decoded = decodeBase64Utf8(trimmed)
    if (decoded && decoded !== trimmed) {
      const decodedUris = parseProxiesFromUris(decoded)
      if (decodedUris.length > 0) return decodedUris

      const decodedYaml = parseProxiesFromYaml(decoded)
      if (decodedYaml.length > 0) return decodedYaml
    }
  } catch {
    // Not valid base64
  }

  return []
}

export const ensureUniqueProxyNames = (
  newProxies: Record<string, any>[],
  existingNames: Iterable<string>,
): Record<string, any>[] => {
  const used = new Set<string>(existingNames)
  return newProxies.map((proxy) => {
    const baseName = String(proxy.name).trim()
    let candidate = baseName
    let suffix = 2
    while (used.has(candidate)) {
      candidate = `${baseName} (${suffix})`
      suffix++
    }
    used.add(candidate)
    return candidate === proxy.name ? { ...proxy } : { ...proxy, name: candidate }
  })
}
