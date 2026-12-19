import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  ensureUniqueProxyNames,
  isShareUri,
  parseProxiesInput,
  parseShareUri,
} from '../uriParser.ts'

describe('uriParser', () => {
  it('recognizes supported share URI schemes', () => {
    assert.equal(isShareUri('vless://uuid@example.com:443#test'), true)
    assert.equal(isShareUri('hy2://pass@example.com:443#test'), true)
    assert.equal(isShareUri('ss://abc@1.2.3.4:8388#ss'), true)
    assert.equal(isShareUri('mailto:user@example.com'), false)
    assert.equal(isShareUri('proxies: []'), false)
  })

  it('parses ss:// SIP002 (base64 userinfo + plugin) and legacy formats', () => {
    const sip002 =
      'ss://' +
      Buffer.from('aes-256-gcm:my-secret').toString('base64') +
      '@1.2.3.4:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dbing.com#HK%20SS'
    const p1 = parseShareUri(sip002)
    assert.ok(p1)
    assert.equal(p1.type, 'ss')
    assert.equal(p1.name, 'HK SS')
    assert.equal(p1.server, '1.2.3.4')
    assert.equal(p1.port, 8388)
    assert.equal(p1.cipher, 'aes-256-gcm')
    assert.equal(p1.password, 'my-secret')
    assert.equal(p1.plugin, 'obfs')
    assert.deepEqual(p1['plugin-opts'], { mode: 'http', host: 'bing.com' })

    const legacy =
      'ss://' +
      Buffer.from('chacha20-ietf-poly1305:pw123@5.6.7.8:9000').toString('base64') +
      '#Legacy'
    const p2 = parseShareUri(legacy)
    assert.ok(p2)
    assert.equal(p2.type, 'ss')
    assert.equal(p2.name, 'Legacy')
    assert.equal(p2.server, '5.6.7.8')
    assert.equal(p2.port, 9000)
    assert.equal(p2.cipher, 'chacha20-ietf-poly1305')
    assert.equal(p2.password, 'pw123')
  })

  it('parses ssr:// URI', () => {
    const pw = Buffer.from('pass123').toString('base64url')
    const remarks = Buffer.from('JP-SSR').toString('base64url')
    const obfsParam = Buffer.from('cloudflare.com').toString('base64url')
    const payload = `jp.example.com:8388:auth_aes128_md5:aes-128-ctr:tls1.2_ticket_auth:${pw}/?remarks=${remarks}&obfsparam=${obfsParam}`
    const uri = 'ssr://' + Buffer.from(payload).toString('base64url')
    const p = parseShareUri(uri)
    assert.ok(p)
    assert.equal(p.type, 'ssr')
    assert.equal(p.name, 'JP-SSR')
    assert.equal(p.server, 'jp.example.com')
    assert.equal(p.port, 8388)
    assert.equal(p.password, 'pass123')
    assert.equal(p['obfs-param'], 'cloudflare.com')
  })

  it('parses vmess:// with TLS using servername (not sni) and ws-opts', () => {
    const json = {
      v: '2',
      ps: 'US-VMess',
      add: 'us.example.com',
      port: '443',
      id: '11111111-2222-3333-4444-555555555555',
      aid: '0',
      scy: 'auto',
      net: 'ws',
      host: 'cdn.example.com',
      path: '/ws',
      tls: 'tls',
      sni: 'sni.example.com',
      fp: 'chrome',
      alpn: 'h2,http/1.1',
      allowInsecure: '1',
    }
    const uri = 'vmess://' + Buffer.from(JSON.stringify(json)).toString('base64')
    const p = parseShareUri(uri)
    assert.ok(p)
    assert.equal(p.type, 'vmess')
    assert.equal(p.name, 'US-VMess')
    assert.equal(p.tls, true)
    assert.equal(p.servername, 'sni.example.com')
    assert.equal(p.sni, undefined)
    assert.equal(p['client-fingerprint'], 'chrome')
    assert.deepEqual(p.alpn, ['h2', 'http/1.1'])
    assert.equal(p['skip-cert-verify'], true)
    assert.equal(p.network, 'ws')
    assert.deepEqual(p['ws-opts'], { path: '/ws', headers: { Host: 'cdn.example.com' } })
  })

  it('parses vless:// REALITY and TLS with servername (not sni)', () => {
    const realityUri =
      'vless://aaaa-bbbb@1.2.3.4:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY123&sid=abcd&type=tcp#HK-Reality'
    const p1 = parseShareUri(realityUri)
    assert.ok(p1)
    assert.equal(p1.type, 'vless')
    assert.equal(p1.name, 'HK-Reality')
    assert.equal(p1.tls, true)
    assert.equal(p1.servername, 'www.microsoft.com')
    assert.equal(p1.sni, undefined)
    assert.equal(p1.flow, 'xtls-rprx-vision')
    assert.equal(p1['client-fingerprint'], 'chrome')
    assert.deepEqual(p1['reality-opts'], { 'public-key': 'PUBKEY123', 'short-id': 'abcd' })

    const grpcUri =
      'vless://aaaa-bbbb@v.example.com:443?security=tls&type=grpc&serviceName=mygrpc&allowInsecure=true#VLESS-gRPC'
    const p2 = parseShareUri(grpcUri)
    assert.ok(p2)
    assert.equal(p2.servername, 'v.example.com')
    assert.equal(p2.sni, undefined)
    assert.equal(p2.network, 'grpc')
    assert.deepEqual(p2['grpc-opts'], { 'grpc-service-name': 'mygrpc' })
    assert.equal(p2['skip-cert-verify'], true)
  })

  it('parses trojan://, hysteria2://, hy2://, hysteria://, tuic://, anytls:// using sni (not servername)', () => {
    const trojan = parseShareUri(
      'trojan://pw@t.example.com:443?sni=sni.t.com&fp=firefox&type=ws&path=%2Ft&host=t.com#Trojan-1',
    )
    assert.ok(trojan)
    assert.equal(trojan.type, 'trojan')
    assert.equal(trojan.sni, 'sni.t.com')
    assert.equal(trojan.servername, undefined)
    assert.equal(trojan.network, 'ws')

    const hy2 = parseShareUri(
      'hy2://secret@hy.example.com:443?sni=hy.example.com&insecure=1&obfs=salamander&obfs-password=opw&up=100&down=500#HY2',
    )
    assert.ok(hy2)
    assert.equal(hy2.type, 'hysteria2')
    assert.equal(hy2.sni, 'hy.example.com')
    assert.equal(hy2.servername, undefined)
    assert.equal(hy2['skip-cert-verify'], true)
    assert.equal(hy2.obfs, 'salamander')
    assert.equal(hy2['obfs-password'], 'opw')

    const hy1 = parseShareUri(
      'hysteria://h1.example.com:443?auth=tok&peer=h1.example.com&upmbps=50&downmbps=100#HY1',
    )
    assert.ok(hy1)
    assert.equal(hy1.type, 'hysteria')
    assert.equal(hy1['auth-str'], 'tok')
    assert.equal(hy1.sni, 'h1.example.com')

    const tuic = parseShareUri(
      'tuic://uuid1:pass1@tuic.example.com:443?sni=tuic.example.com&congestion_control=bbr&udp_relay_mode=native&alpn=h3#TUIC',
    )
    assert.ok(tuic)
    assert.equal(tuic.type, 'tuic')
    assert.equal(tuic.sni, 'tuic.example.com')
    assert.equal(tuic.servername, undefined)
    assert.equal(tuic['congestion-controller'], 'bbr')
    assert.equal(tuic['udp-relay-mode'], 'native')
    assert.deepEqual(tuic.alpn, ['h3'])

    const anytls = parseShareUri(
      'anytls://mypass@any.example.com:443?sni=any.example.com&fp=chrome&alpn=h2#AnyTLS',
    )
    assert.ok(anytls)
    assert.equal(anytls.type, 'anytls')
    assert.equal(anytls.sni, 'any.example.com')
    assert.equal(anytls.servername, undefined)
    assert.equal(anytls['client-fingerprint'], 'chrome')
  })

  it('parses socks5:// and http(s):// URIs', () => {
    const socks = parseShareUri('socks5://user:pass@127.0.0.1:1080#LocalSocks')
    assert.ok(socks)
    assert.equal(socks.type, 'socks5')
    assert.equal(socks.username, 'user')
    assert.equal(socks.password, 'pass')
    assert.equal(socks.port, 1080)

    const https = parseShareUri('https://u:p@proxy.example.com:8443?insecure=1#HTTPS')
    assert.ok(https)
    assert.equal(https.type, 'http')
    assert.equal(https.tls, true)
    assert.equal(https['skip-cert-verify'], true)
  })

  it('parses multi-format inputs (plain URI list, base64, YAML single/array/proxies) and deduplicates names', () => {
    const multiUris = [
      'trojan://pw@a.example.com:443#NodeA',
      'vless://u@b.example.com:443?security=tls#NodeB',
    ].join('\n')
    assert.equal(parseProxiesInput(multiUris).length, 2)

    const b64 = Buffer.from(multiUris).toString('base64')
    assert.equal(parseProxiesInput(b64).length, 2)

    const singleYaml = 'name: Single\ntype: ss\nserver: 1.1.1.1\nport: 8388\ncipher: aes-128-gcm\npassword: p'
    assert.equal(parseProxiesInput(singleYaml).length, 1)

    const yamlList = 'proxies:\n  - name: Y1\n    type: ss\n    server: 1.1.1.1\n    port: 8388'
    assert.equal(parseProxiesInput(yamlList).length, 1)

    const deduped = ensureUniqueProxyNames(
      [
        { name: 'HK', type: 'ss' },
        { name: 'HK', type: 'vless' },
      ],
      ['HK'],
    )
    assert.deepEqual(
      deduped.map((p) => p.name),
      ['HK (2)', 'HK (3)'],
    )
  })
})
