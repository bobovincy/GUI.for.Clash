import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  detectDialerCycles,
  resolveProxyConfigWithChains,
  rewriteSubProxyPrefix,
  sanitizeChainedProxy,
  validateChains,
} from '../chain.ts'

describe('chained proxy logic & SSL fixes', () => {
  it('strips tfo/mptcp and normalizes TLS SNI/servername per protocol on chained copies', () => {
    const vlessBadSni = {
      name: 'VLESS-Exit',
      type: 'vless',
      server: 'exit.example.com',
      port: 443,
      uuid: 'abc',
      tls: true,
      sni: 'real.example.com', // wrong field name for vless
      tfo: true,
      mptcp: true,
    }
    const fixedVless = sanitizeChainedProxy(vlessBadSni)
    assert.equal(fixedVless.tfo, undefined)
    assert.equal(fixedVless.mptcp, undefined)
    assert.equal(fixedVless.servername, 'real.example.com')
    assert.equal(fixedVless.sni, undefined)

    const trojanBadServername = {
      name: 'Trojan-Exit',
      type: 'trojan',
      server: 't.example.com',
      port: 443,
      password: 'pw',
      servername: 'sni.t.com', // wrong field name for trojan
      tfo: true,
    }
    const fixedTrojan = sanitizeChainedProxy(trojanBadServername, { skipCertVerify: true })
    assert.equal(fixedTrojan.sni, 'sni.t.com')
    assert.equal(fixedTrojan.servername, undefined)
    assert.equal(fixedTrojan.tfo, undefined)
    assert.equal(fixedTrojan['skip-cert-verify'], true)

    // Defaults servername/sni to domain server when neither is set
    const vlessNoSni = {
      name: 'VLESS-Domain',
      type: 'vless',
      server: 'node.example.com',
      port: 443,
      uuid: 'u',
      tls: true,
    }
    assert.equal(sanitizeChainedProxy(vlessNoSni).servername, 'node.example.com')
  })

  it('generates multi-hop chain clones, auto-includes entry nodes, and enables udp for QUIC exits', () => {
    const groups: any[] = [
      {
        id: 'g1',
        name: 'Select',
        type: 'select',
        proxies: [{ id: 'c1', type: 'Chain', name: 'ExitHY2@MyChain' }],
        use: [],
      },
    ]
    const chains: any[] = [
      {
        id: 'c1',
        name: 'MyChain',
        enable: true,
        skipCertVerify: true,
        hops: [
          { type: 'proxy', subId: 'sub1', id: 'p1', name: 'EntrySS' },
          { type: 'proxy', subId: 'sub1', id: 'p2', name: 'RelayVLESS' },
          { type: 'proxy', subId: 'sub2', id: 'p3', name: 'ExitHY2' },
        ],
      },
    ]
    const proxyMap = {
      sub1: [
        { name: 'EntrySS', type: 'ss', server: '1.1.1.1', port: 8388, cipher: 'aes-128-gcm', password: 'p' },
        { name: 'RelayVLESS', type: 'vless', server: 'relay.example.com', port: 443, uuid: 'u', tls: true, tfo: true },
      ],
      sub2: [
        { name: 'ExitHY2', type: 'hysteria2', server: 'hy2.example.com', port: 443, password: 'pw', tfo: true },
      ],
    }

    const res = resolveProxyConfigWithChains({
      groups,
      chains,
      proxyMap,
      subNameMap: { sub1: 'Sub1', sub2: 'Sub2' },
      builtInOutbounds: ['DIRECT', 'REJECT'],
    })

    // EntrySS was NOT in any proxy group, yet it must be auto-included!
    const entry = res.proxies.find((p) => p.name === 'EntrySS')
    assert.ok(entry)

    // Intermediate relay clone
    const relay = res.proxies.find((p) => p.name === 'RelayVLESS@MyChain#1')
    assert.ok(relay)
    assert.equal(relay['dialer-proxy'], 'EntrySS')
    assert.equal(relay.tfo, undefined)
    assert.equal(relay.servername, 'relay.example.com')
    assert.equal(relay['skip-cert-verify'], true)
    // Next hop is hysteria2 (UDP-based), so relay must have udp: true
    assert.equal(relay.udp, true)

    // Final exit clone
    const exit = res.proxies.find((p) => p.name === 'ExitHY2@MyChain')
    assert.ok(exit)
    assert.equal(exit['dialer-proxy'], 'RelayVLESS@MyChain#1')
    assert.equal(exit.tfo, undefined)
    assert.equal(exit.sni, 'hy2.example.com')
    assert.equal(exit['skip-cert-verify'], true)
    assert.equal(res.chainNameMap.c1, 'ExitHY2@MyChain')
  })

  it('recursively pulls in missing manual dialer-proxy entry dependencies across subscriptions', () => {
    const groups: any[] = [
      {
        id: 'g1',
        name: 'Select',
        type: 'select',
        proxies: [{ id: 'p2', type: 'sub2', name: 'Landing' }],
        use: [],
      },
    ]
    const proxyMap = {
      sub1: [
        { name: 'HiddenEntry', type: 'ss', server: '1.1.1.1', port: 8388 },
      ],
      sub2: [
        { name: 'Landing', type: 'trojan', server: '2.2.2.2', port: 443, password: 'x', 'dialer-proxy': 'HiddenEntry', tfo: true },
      ],
    }

    const res = resolveProxyConfigWithChains({
      groups,
      chains: [],
      proxyMap,
      builtInOutbounds: ['DIRECT'],
    })

    assert.ok(res.proxies.some((p) => p.name === 'HiddenEntry'))
    const landing = res.proxies.find((p) => p.name === 'Landing')
    assert.ok(landing)
    assert.equal(landing.tfo, undefined)
  })

  it('disambiguates duplicate proxy names across subscriptions without silently dropping', () => {
    const groups: any[] = [
      {
        id: 'g1',
        name: 'Select',
        type: 'select',
        proxies: [
          { id: '1', type: 'sub1', name: 'HK-01' },
          { id: '2', type: 'sub2', name: 'HK-01' },
        ],
        use: [],
      },
    ]
    const proxyMap = {
      sub1: [{ name: 'HK-01', type: 'ss', server: '1.1.1.1', port: 8388 }],
      sub2: [{ name: 'HK-01', type: 'vless', server: '2.2.2.2', port: 443 }],
    }

    const res = resolveProxyConfigWithChains({
      groups,
      chains: [],
      proxyMap,
      subNameMap: { sub1: 'AirportA', sub2: 'AirportB' },
    })

    assert.equal(res.proxies.length, 2)
    assert.equal(res.proxyNameOverrides['sub1::HK-01'], 'HK-01')
    assert.equal(res.proxyNameOverrides['sub2::HK-01'], 'HK-01 (AirportB)')
  })

  it('rewrites intra-subscription dialer-proxy references when proxyPrefix is applied', () => {
    const proxies = [
      { name: 'Entry', type: 'ss' },
      { name: 'Exit', type: 'trojan', 'dialer-proxy': 'Entry' },
      { name: 'External', type: 'trojan', 'dialer-proxy': 'SomeGroup' },
    ]
    rewriteSubProxyPrefix(proxies, '[HK] ')
    assert.equal(proxies[0]!.name, '[HK] Entry')
    assert.equal(proxies[1]!.name, '[HK] Exit')
    assert.equal(proxies[1]!['dialer-proxy'], '[HK] Entry')
    assert.equal(proxies[2]!['dialer-proxy'], 'SomeGroup')
  })

  it('detects circular dialer-proxy references and validates chains', () => {
    const cycles = detectDialerCycles([
      { name: 'A', 'dialer-proxy': 'B' },
      { name: 'B', 'dialer-proxy': 'A' },
    ])
    assert.equal(cycles.length, 1)

    const issues = validateChains({
      chains: [
        {
          id: 'c1',
          name: 'BadChain',
          enable: true,
          hops: [
            { type: 'proxy', subId: 's1', id: 'p1', name: 'NoUdpSS' },
            { type: 'proxy', subId: 's1', id: 'p2', name: 'ExitHY2' },
            { type: 'proxy', subId: 's1', id: 'p1', name: 'NoUdpSS' }, // cycle
          ],
        },
        {
          id: 'c2',
          name: 'GroupExit',
          enable: true,
          hops: [
            { type: 'proxy', subId: 's1', id: 'p1', name: 'NoUdpSS' },
            { type: 'group', id: 'g1', name: 'MyGroup' },
          ],
        },
      ],
      groups: [{ id: 'g1', name: 'MyGroup' } as any],
      subscribes: [
        {
          id: 's1',
          name: 'Sub1',
          proxies: [
            { id: 'p1', name: 'NoUdpSS', type: 'ss' },
            { id: 'p2', name: 'ExitHY2', type: 'hysteria2' },
          ],
        },
      ],
      proxyDetailsMap: {
        s1: [
          { name: 'NoUdpSS', type: 'ss', server: '1.1.1.1', port: 8388, udp: false },
          { name: 'ExitHY2', type: 'hysteria2', server: 'hy.example.com', port: 443 },
        ],
      },
    })

    const codes = issues.map((i) => i.code)
    assert.ok(codes.includes('circularReference'))
    assert.ok(codes.includes('udpMismatch'))
    assert.ok(codes.includes('tlsDomainHint'))
    assert.ok(codes.includes('groupAsNonEntry'))
  })
})
