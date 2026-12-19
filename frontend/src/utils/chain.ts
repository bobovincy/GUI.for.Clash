const cloneObj = <T>(val: T): T => JSON.parse(JSON.stringify(val))
const IPV4_RE = /^((25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(25[0-5]|2[0-4]\d|[01]?\d\d?)$/
const isIpHost = (host: string): boolean => {
  if (!host) return false
  const cleaned = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host
  return IPV4_RE.test(cleaned) || (/^[0-9a-fA-F:.]+$/.test(cleaned) && cleaned.includes(':'))
}

export const UDP_BASED_PROTOCOLS = new Set([
  'hysteria',
  'hysteria2',
  'tuic',
  'wireguard',
  'juicity',
])

export const SERVERNAME_TLS_PROTOCOLS = new Set(['vless', 'vmess'])
export const SNI_TLS_PROTOCOLS = new Set(['trojan', 'hysteria', 'hysteria2', 'tuic', 'anytls'])

export interface ChainValidationIssue {
  chainId: string
  chainName: string
  level: 'error' | 'warning'
  code:
    | 'tooFewHops'
    | 'missingTarget'
    | 'groupAsNonEntry'
    | 'circularReference'
    | 'udpMismatch'
    | 'tlsDomainHint'
  detail?: string
}

export const isTlsProxy = (proxy: Record<string, any>): boolean => {
  const type = String(proxy.type || '').toLowerCase()
  if (SNI_TLS_PROTOCOLS.has(type)) return true
  if (proxy.tls === true || Boolean(proxy['reality-opts'])) return true
  return false
}

export const sanitizeChainedProxy = (
  proxy: Record<string, any>,
  options: { skipCertVerify?: boolean } = {},
): Record<string, any> => {
  const copy = cloneObj(proxy)
  const type = String(copy.type || '').toLowerCase()

  // TFO and MPTCP over dialer-proxy frequently break TLS handshakes in Mihomo
  delete copy.tfo
  delete copy.mptcp

  // Normalize TLS SNI field per Mihomo protocol specification
  if (SERVERNAME_TLS_PROTOCOLS.has(type)) {
    if (copy.sni && !copy.servername) {
      copy.servername = copy.sni
    }
    delete copy.sni
    if (
      (copy.tls === true || Boolean(copy['reality-opts'])) &&
      !copy.servername &&
      typeof copy.server === 'string' &&
      copy.server.trim() &&
      !isIpHost(copy.server.trim())
    ) {
      copy.servername = copy.server.trim()
    }
  } else if (SNI_TLS_PROTOCOLS.has(type)) {
    if (copy.servername && !copy.sni) {
      copy.sni = copy.servername
    }
    delete copy.servername
    if (
      !copy.sni &&
      typeof copy.server === 'string' &&
      copy.server.trim() &&
      !isIpHost(copy.server.trim())
    ) {
      copy.sni = copy.server.trim()
    }
  }

  if (options.skipCertVerify && isTlsProxy(copy)) {
    copy['skip-cert-verify'] = true
  }

  return copy
}

export const getChainProxyName = (chain: { id: string; name: string }, exitName: string): string => {
  const label = chain.name.trim() || chain.id
  return `${exitName}@${label}`
}

export const rewriteSubProxyPrefix = (proxies: Record<string, any>[], prefix: string): void => {
  if (!prefix) return
  const renameMap = new Map<string, string>()

  proxies.forEach((v) => {
    const oldName = String(v.name || '')
    const newName = oldName.startsWith(prefix) ? oldName : prefix + oldName
    if (oldName && newName !== oldName) {
      renameMap.set(oldName, newName)
    }
    v.name = newName
  })

  proxies.forEach((v) => {
    const dialer = v['dialer-proxy']
    if (typeof dialer === 'string' && renameMap.has(dialer)) {
      v['dialer-proxy'] = renameMap.get(dialer)
    }
  })
}

export const detectDialerCycles = (proxies: Record<string, any>[]): string[][] => {
  const dialerMap = new Map<string, string>()
  for (const p of proxies) {
    if (typeof p.name === 'string' && typeof p['dialer-proxy'] === 'string' && p['dialer-proxy']) {
      dialerMap.set(p.name, p['dialer-proxy'])
    }
  }

  const cycles: string[][] = []
  const visited = new Set<string>()

  for (const start of dialerMap.keys()) {
    if (visited.has(start)) continue
    const path: string[] = []
    const pathIndex = new Map<string, number>()
    let curr: string | undefined = start

    while (curr) {
      if (pathIndex.has(curr)) {
        cycles.push(path.slice(pathIndex.get(curr)!).concat(curr))
        break
      }
      if (visited.has(curr)) break
      pathIndex.set(curr, path.length)
      path.push(curr)
      curr = dialerMap.get(curr)
    }

    for (const node of path) visited.add(node)
  }

  return cycles
}

export interface ResolveProxiesResult {
  proxies: Record<string, any>[]
  proxyNameOverrides: Record<string, string>
  chainNameMap: Record<string, string>
}

export const resolveProxyConfigWithChains = (params: {
  groups: App.Profile['proxyGroupsConfig']
  chains: App.Profile['chainsConfig']
  proxyMap: Record<string, Record<string, any>[]>
  subNameMap?: Record<string, string>
  builtInOutbounds?: string[]
}): ResolveProxiesResult => {
  const { groups, chains = [], proxyMap, subNameMap = {}, builtInOutbounds = [] } = params

  const groupNames = new Set(groups.map((g) => g.name))
  const groupIdToName = new Map(groups.map((g) => [g.id, g.name]))
  const builtInSet = new Set(builtInOutbounds)

  const proxiesList: Record<string, any>[] = []
  // Maps "${subId}::${originalName}" -> final unique name in proxiesList
  const keyToFinalName = new Map<string, string>()
  // Maps finalName -> proxy object in proxiesList
  const finalNameToProxy = new Map<string, Record<string, any>>()
  // Track which subId owns each base proxy so intra-sub dialer-proxy can resolve accurately
  const finalNameToSubId = new Map<string, string>()

  const allocateUniqueName = (baseName: string, subId?: string): string => {
    if (!finalNameToProxy.has(baseName)) return baseName
    if (subId && subNameMap[subId]) {
      const withSub = `${baseName} (${subNameMap[subId]})`
      if (!finalNameToProxy.has(withSub)) return withSub
    }
    let idx = 2
    while (finalNameToProxy.has(`${baseName} #${idx}`)) {
      idx++
    }
    return `${baseName} #${idx}`
  }

  const ensureSubProxy = (
    subId: string,
    proxyName: string,
    requireUdp = false,
  ): Record<string, any> | null => {
    const key = `${subId}::${proxyName}`
    const existingFinalName = keyToFinalName.get(key)
    if (existingFinalName) {
      const existing = finalNameToProxy.get(existingFinalName)!
      if (requireUdp && existing.udp === undefined) {
        existing.udp = true
      }
      return existing
    }

    const list = proxyMap[subId]
    if (!list) return null
    const raw = list.find((v) => v.name === proxyName)
    if (!raw) return null

    const copy = cloneObj(raw)
    const finalName = allocateUniqueName(copy.name, subId)
    copy.name = finalName
    if (requireUdp && copy.udp === undefined) {
      copy.udp = true
    }

    keyToFinalName.set(key, finalName)
    finalNameToProxy.set(finalName, copy)
    finalNameToSubId.set(finalName, subId)
    proxiesList.push(copy)
    return copy
  }

  // 1. Collect proxies explicitly referenced by proxy groups
  for (const group of groups) {
    for (const ref of group.proxies) {
      if (ref.type === 'Built-In' || ref.type === 'Chain') continue
      ensureSubProxy(ref.type, ref.name)
    }
  }

  // 2. Generate cloned proxies for enabled chains
  const chainNameMap: Record<string, string> = {}

  for (const chain of chains) {
    if (!chain.enable || !chain.hops || chain.hops.length < 2) continue

    const entryHop = chain.hops[0]!
    let prevHopName = ''

    if (entryHop.type === 'group') {
      const gName = groupIdToName.get(entryHop.id) || entryHop.name
      if (!gName || !groupNames.has(gName)) continue
      prevHopName = gName
    } else if (entryHop.type === 'proxy' && entryHop.subId) {
      const nextHop = chain.hops[1]
      const nextRaw =
        nextHop?.type === 'proxy' && nextHop.subId
          ? proxyMap[nextHop.subId]?.find((p) => p.name === nextHop.name)
          : undefined
      const needUdp = Boolean(nextRaw && UDP_BASED_PROTOCOLS.has(String(nextRaw.type || '').toLowerCase()))
      const entryProxy = ensureSubProxy(entryHop.subId, entryHop.name, needUdp)
      if (!entryProxy) continue
      prevHopName = entryProxy.name
    } else {
      continue
    }

    let valid = true
    let finalChainProxyName = ''

    for (let i = 1; i < chain.hops.length; i++) {
      const hop = chain.hops[i]!
      if (hop.type !== 'proxy' || !hop.subId) {
        valid = false
        break
      }
      const raw = proxyMap[hop.subId]?.find((p) => p.name === hop.name)
      if (!raw) {
        valid = false
        break
      }

      const isFinal = i === chain.hops.length - 1
      const desiredName = isFinal
        ? getChainProxyName(chain, raw.name)
        : `${raw.name}@${chain.name.trim() || chain.id}#${i}`
      const uniqueName = allocateUniqueName(desiredName)

      const clone = sanitizeChainedProxy(raw, { skipCertVerify: chain.skipCertVerify })
      clone.name = uniqueName
      clone['dialer-proxy'] = prevHopName

      // If the NEXT hop is UDP-based, ensure this intermediate hop has udp: true when unset
      const nextHop = chain.hops[i + 1]
      if (nextHop?.type === 'proxy' && nextHop.subId) {
        const nextRaw = proxyMap[nextHop.subId]?.find((p) => p.name === nextHop.name)
        if (nextRaw && UDP_BASED_PROTOCOLS.has(String(nextRaw.type || '').toLowerCase())) {
          if (clone.udp === undefined) {
            clone.udp = true
          }
        }
      }

      finalNameToProxy.set(uniqueName, clone)
      proxiesList.push(clone)
      prevHopName = uniqueName
      if (isFinal) {
        finalChainProxyName = uniqueName
      }
    }

    if (valid && finalChainProxyName) {
      chainNameMap[chain.id] = finalChainProxyName
    }
  }

  // 3. Recursively pull in any missing dialer-proxy dependencies (including manual dialer-proxy in YAML)
  const visitedDialers = new Set<string>()
  const findProxyAcrossSubs = (
    name: string,
    preferredSubId?: string,
  ): { subId: string; proxy: Record<string, any> } | null => {
    if (preferredSubId && proxyMap[preferredSubId]) {
      const found = proxyMap[preferredSubId]!.find((p) => p.name === name)
      if (found) return { subId: preferredSubId, proxy: found }
    }
    for (const [subId, list] of Object.entries(proxyMap)) {
      const found = list.find((p) => p.name === name)
      if (found) return { subId, proxy: found }
    }
    return null
  }

  // Use index loop so newly pushed dependencies are also scanned recursively
  for (let i = 0; i < proxiesList.length; i++) {
    const proxy = proxiesList[i]!
    const dialer = proxy['dialer-proxy']
    if (typeof dialer !== 'string' || !dialer.trim()) continue

    // Sanitize manually written dialer-proxy entries as well (strip tfo/mptcp, normalize SNI)
    if (proxy.tfo !== undefined || proxy.mptcp !== undefined) {
      delete proxy.tfo
      delete proxy.mptcp
    }

    const dialerName = dialer.trim()
    const ownerSubId = finalNameToSubId.get(proxy.name)

    // If the dialer refers to a renamed proxy within the same subscription, rewrite the reference
    if (ownerSubId && keyToFinalName.has(`${ownerSubId}::${dialerName}`)) {
      const renamed = keyToFinalName.get(`${ownerSubId}::${dialerName}`)!
      if (renamed !== dialerName) {
        proxy['dialer-proxy'] = renamed
      }
      continue
    }

    if (
      finalNameToProxy.has(dialerName) ||
      groupNames.has(dialerName) ||
      builtInSet.has(dialerName)
    ) {
      // If current proxy is UDP-based and dialer is a proxy with unset udp, enable udp
      if (
        UDP_BASED_PROTOCOLS.has(String(proxy.type || '').toLowerCase()) &&
        finalNameToProxy.has(dialerName)
      ) {
        const dp = finalNameToProxy.get(dialerName)!
        if (dp.udp === undefined) dp.udp = true
      }
      continue
    }

    const visitKey = `${ownerSubId || '*'}::${dialerName}`
    if (visitedDialers.has(visitKey)) continue
    visitedDialers.add(visitKey)

    const found = findProxyAcrossSubs(dialerName, ownerSubId)
    if (found) {
      const needUdp = UDP_BASED_PROTOCOLS.has(String(proxy.type || '').toLowerCase())
      const pulled = ensureSubProxy(found.subId, found.proxy.name, needUdp)
      if (pulled && pulled.name !== dialerName) {
        proxy['dialer-proxy'] = pulled.name
      }
    }
  }

  const proxyNameOverrides: Record<string, string> = {}
  for (const [k, v] of keyToFinalName.entries()) {
    proxyNameOverrides[k] = v
  }

  return {
    proxies: proxiesList,
    proxyNameOverrides,
    chainNameMap,
  }
}

export const validateChains = (params: {
  chains: App.Profile['chainsConfig']
  groups: App.Profile['proxyGroupsConfig']
  subscribes: { id: string; name: string; proxies: { id: string; name: string; type: string }[] }[]
  proxyDetailsMap?: Record<string, Record<string, any>[]>
}): ChainValidationIssue[] => {
  const { chains = [], groups = [], subscribes = [], proxyDetailsMap = {} } = params
  const issues: ChainValidationIssue[] = []

  const groupIdMap = new Map(groups.map((g) => [g.id, g]))
  const subMap = new Map(subscribes.map((s) => [s.id, s]))

  for (const chain of chains) {
    if (!chain.enable) continue
    const chainName = chain.name || chain.id

    if (!chain.hops || chain.hops.length < 2) {
      issues.push({
        chainId: chain.id,
        chainName,
        level: 'error',
        code: 'tooFewHops',
      })
      continue
    }

    const seenTargets = new Set<string>()
    let prevProxyDetail: Record<string, any> | undefined
    let prevProxyType = ''

    for (let i = 0; i < chain.hops.length; i++) {
      const hop = chain.hops[i]!
      const targetKey = `${hop.type}:${hop.subId || ''}:${hop.id || hop.name}`

      if (seenTargets.has(targetKey)) {
        issues.push({
          chainId: chain.id,
          chainName,
          level: 'error',
          code: 'circularReference',
          detail: hop.name,
        })
      }
      seenTargets.add(targetKey)

      if (hop.type === 'group') {
        if (i > 0) {
          issues.push({
            chainId: chain.id,
            chainName,
            level: 'error',
            code: 'groupAsNonEntry',
            detail: hop.name,
          })
        }
        if (!groupIdMap.has(hop.id)) {
          issues.push({
            chainId: chain.id,
            chainName,
            level: 'error',
            code: 'missingTarget',
            detail: hop.name,
          })
        }
        prevProxyDetail = undefined
        prevProxyType = ''
        continue
      }

      // hop.type === 'proxy'
      const sub = hop.subId ? subMap.get(hop.subId) : undefined
      const meta = sub?.proxies.find((p) => p.id === hop.id || p.name === hop.name)
      if (!sub || !meta) {
        issues.push({
          chainId: chain.id,
          chainName,
          level: 'error',
          code: 'missingTarget',
          detail: hop.name,
        })
        prevProxyDetail = undefined
        prevProxyType = ''
        continue
      }

      const detail = proxyDetailsMap[sub.id]?.find((p) => p.name === meta.name)
      const currentType = String(detail?.type || meta.type || '').toLowerCase()

      if (i > 0) {
        // Check UDP compatibility when current hop is UDP-based
        if (UDP_BASED_PROTOCOLS.has(currentType)) {
          const prevExplicitNoUdp =
            prevProxyDetail?.udp === false || prevProxyType === 'http'
          if (prevExplicitNoUdp) {
            issues.push({
              chainId: chain.id,
              chainName,
              level: 'warning',
              code: 'udpMismatch',
              detail: `${chain.hops[i - 1]!.name} -> ${meta.name}`,
            })
          }
        }

        // Tip when TLS exit uses a domain server (DNS pollution can cause SSL cert mismatch)
        const usesTls = detail
          ? isTlsProxy(detail)
          : SNI_TLS_PROTOCOLS.has(currentType) || currentType === 'vless'
        const server = detail?.server
        if (
          usesTls &&
          !chain.skipCertVerify &&
          detail?.['skip-cert-verify'] !== true &&
          typeof server === 'string' &&
          server.trim() &&
          !isIpHost(server.trim())
        ) {
          issues.push({
            chainId: chain.id,
            chainName,
            level: 'warning',
            code: 'tlsDomainHint',
            detail: meta.name,
          })
        }
      }

      prevProxyDetail = detail
      prevProxyType = currentType
    }
  }

  return issues
}
