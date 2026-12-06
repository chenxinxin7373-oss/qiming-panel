import { useEffect, useState } from 'react'
import { api, ApiError, AuthError } from '../api'
import { fmtBytes } from '../lib'
import type { Inbound, InboundLink, InboundPing, Node, PortCheckResult, ProbeResult, RealityKeypair, Server, SuggestPortResult } from '../types'
import { ErrorBox, Loading, errText } from '../ui'

const DEFAULT_SETTINGS = `{
  "clients": [],
  "decryption": "none"
}`

const DEFAULT_STREAM = `{
  "network": "tcp",
  "security": "reality",
  "realitySettings": {
    "dest": "www.example.com:443",
    "serverNames": ["www.example.com"],
    "privateKey": "请填入 xray x25519 生成的私钥",
    "publicKey": "请填入对应的公钥",
    "shortId": "",
    "fingerprint": "chrome"
  }
}`

// --- simple mode (ADR-007) ---

// REALITY dest presets: well-known sites that make good fallback
// targets. The user picks one or types a custom domain; the server
// appends :443 and uses the host as the SNI.
const DEST_PRESETS = [
  'www.microsoft.com',
  'www.google.com',
  'www.cloudflare.com',
  'www.apple.com',
  'dl.google.com',
  'www.amazon.com',
]

const FINGERPRINTS = ['chrome', 'firefox', 'safari', 'edge', 'ios', 'android']

// Shadowsocks methods the simple form offers (ADR-009): the two
// SS2022 methods first (256-bit default), then the legacy ciphers.
// 2022-blake3-chacha20-poly1305 is deliberately absent — Xray
// rejects it for multi-user inbounds.
const SS_METHODS = [
  '2022-blake3-aes-256-gcm',
  '2022-blake3-aes-128-gcm',
  'aes-256-gcm',
  'aes-128-gcm',
  'chacha20-poly1305',
  'xchacha20-poly1305',
]

type SimpleProtocol = 'vless' | 'trojan' | 'shadowsocks' | 'vmess' | 'hysteria2' | 'socks5'

interface SimpleForm {
  protocol: SimpleProtocol
  port: string
  name: string
  group: string // free-text group label (ADR-015); '' = ungrouped
  destPreset: string // a preset host, or 'custom'
  destCustom: string
  fingerprint: string
  privateKey: string
  publicKey: string
  shortId: string
  // spiderX (ADR-023): the optional REALITY spider path, e.g. "/".
  // "" = unset. Only the REALITY combinations send it.
  spiderX: string
  ssMethod: string
  ssPassword: string // SS2022 server key, preserved across edits (not shown)
  trojanSecurity: 'reality' | 'tls' // trojan only: REALITY (default) or TLS (panel-domain cert)
  vmessNetwork: 'tcp' | 'ws' // vmess only
  vmessSecurity: '' | 'tls' // vmess only, tcp only: '' = plain, 'tls' = TLS (panel-domain cert)
  wsPath: string // vmess / vless ws path (empty = /vmess / /vless)
  wsHost: string // vmess / vless ws Host header (empty = none)
  // Transport-extension fields (ADR-019): the transport selects
  // the combination, and the simple form only offers the legal
  // ones — illegal combinations cannot be selected at all.
  transport: 'tcp' | 'ws' | 'grpc' | 'xhttp' // vless / trojan only
  vlessSecurity: 'reality' | 'tls' // vless only, xhttp only: REALITY (default) or TLS
  grpcServiceName: string // grpc only (empty = grpc)
  xhttpPath: string // xhttp only (empty = /xhttp)
  xhttpMode: 'auto' | 'packet-up' | 'stream-up' | 'stream-one' // xhttp only
  xhttpHost: string // xhttp only (empty = none)
  // Node rate (ADR-025): billed traffic on this inbound is
  // (up+down) x plan direction rate x this rate. '1' = no markup.
  billingMultiplier: string
}

const emptySimpleForm: SimpleForm = {
  protocol: 'vless',
  port: '443',
  name: '',
  group: '',
  destPreset: 'www.microsoft.com',
  destCustom: '',
  fingerprint: 'chrome',
  privateKey: '',
  publicKey: '',
  shortId: '',
  spiderX: '',
  ssMethod: '2022-blake3-aes-256-gcm',
  ssPassword: '',
  billingMultiplier: '1',
  trojanSecurity: 'reality',
  vmessNetwork: 'tcp',
  vmessSecurity: '',
  wsPath: '/vmess',
  wsHost: '',
  transport: 'tcp',
  vlessSecurity: 'reality',
  grpcServiceName: 'grpc',
  xhttpPath: '/xhttp',
  xhttpMode: 'auto',
  xhttpHost: '',
}

/** True when the simple form builds a TLS inbound (ADR-014 §4,
 * ADR-019): Hysteria2, Trojan + TLS, VLESS + WS + TLS, VLESS +
 * XHTTP + TLS, or VMess + TCP + TLS. Those need the panel domain's
 * ACME certificate — no dest, no REALITY keypair. */
function simpleIsTLS(f: SimpleForm): boolean {
  if (f.protocol === 'hysteria2') return true
  if (f.protocol === 'trojan') return f.transport === 'tcp' && f.trojanSecurity === 'tls'
  if (f.protocol === 'vless') {
    return f.transport === 'ws' || (f.transport === 'xhttp' && f.vlessSecurity === 'tls')
  }
  if (f.protocol === 'vmess') return f.vmessNetwork === 'tcp' && f.vmessSecurity === 'tls'
  return false
}

/** True when the simple form builds a REALITY inbound: VLESS over
 * TCP / gRPC / XHTTP+REALITY, or Trojan over TCP / gRPC. Those need
 * the dest + keypair. */
function simpleIsReality(f: SimpleForm): boolean {
  if (f.protocol === 'vless') {
    return f.transport === 'tcp' || f.transport === 'grpc' || (f.transport === 'xhttp' && f.vlessSecurity === 'reality')
  }
  if (f.protocol === 'trojan') return f.trojanSecurity === 'reality'
  return false
}

/** The REALITY target host the simple form currently points at. */
function simpleDestHost(f: SimpleForm): string {
  return f.destPreset === 'custom' ? f.destCustom.trim() : f.destPreset
}

/** Build the stream_settings JSON for a simple form (used by simple
 * edit, which PATCHes through the expert endpoint — the server
 * re-validates it exactly like an expert submission). Shadowsocks is
 * plain TCP with no security; VLESS / Trojan+REALITY share the
 * REALITY stream; VMess is TCP or WS; Hysteria2 and Trojan+TLS are
 * plain TLS on the panel domain's certificate (serverName empty =
 * panel domain, filled in by the server — ADR-014 §4). */
/** Build the stream_settings JSON for a simple form (used by simple
 * edit, which PATCHes through the expert endpoint — the server
 * re-validates it exactly like an expert submission). Shadowsocks
 * and SOCKS5 are plain TCP with no security; VLESS / Trojan+REALITY
 * share the REALITY stream (TCP / gRPC / XHTTP); VLESS + WS + TLS,
 * VLESS + XHTTP + TLS, Trojan + TLS and VMess + TCP + TLS are plain
 * TLS on the panel domain's certificate (serverName empty = panel
 * domain, filled in by the server — ADR-014 §4); VMess is TCP or
 * WS. The transport selects the combination — only the legal ones
 * are reachable from the simple form (ADR-019). */
function buildSimpleStream(f: SimpleForm): string {
  if (f.protocol === 'shadowsocks' || f.protocol === 'socks5') {
    return JSON.stringify({ network: 'tcp' }, null, 2)
  }
  if (f.protocol === 'vmess') {
    if (f.vmessSecurity === 'tls') {
      return JSON.stringify(
        {
          network: 'tcp',
          security: 'tls',
          tlsSettings: { serverName: '' },
        },
        null,
        2,
      )
    }
    if (f.vmessNetwork === 'ws') {
      const ws: { path: string; headers?: { Host: string } } = { path: f.wsPath.trim() || '/vmess' }
      if (f.wsHost.trim()) ws.headers = { Host: f.wsHost.trim() }
      return JSON.stringify({ network: 'ws', wsSettings: ws }, null, 2)
    }
    return JSON.stringify({ network: 'tcp' }, null, 2)
  }
  if (f.protocol === 'hysteria2') {
    return JSON.stringify(
      {
        network: 'hysteria',
        security: 'tls',
        tlsSettings: { serverName: '', alpn: ['h3'] },
      },
      null,
      2,
    )
  }
  if (f.protocol === 'trojan' && f.transport === 'tcp' && f.trojanSecurity === 'tls') {
    return JSON.stringify(
      {
        network: 'tcp',
        security: 'tls',
        tlsSettings: { serverName: '' },
      },
      null,
      2,
    )
  }
  if (f.protocol === 'vless' && f.transport === 'ws') {
    // VLESS + WS + TLS (ADR-019): TLS on the panel domain's
    // certificate; the ws host rides top-level (Xray 26.11.9
    // deprecated headers.Host).
    const ws: { path: string; host?: string } = { path: f.wsPath.trim() || '/vless' }
    if (f.wsHost.trim()) ws.host = f.wsHost.trim()
    return JSON.stringify(
      {
        network: 'ws',
        security: 'tls',
        tlsSettings: { serverName: '' },
        wsSettings: ws,
      },
      null,
      2,
    )
  }
  if (f.protocol === 'vless' && f.transport === 'xhttp' && f.vlessSecurity === 'tls') {
    const xhttp: { path: string; mode: string; host?: string } = {
      path: f.xhttpPath.trim() || '/xhttp',
      mode: f.xhttpMode,
    }
    if (f.xhttpHost.trim()) xhttp.host = f.xhttpHost.trim()
    return JSON.stringify(
      {
        network: 'xhttp',
        security: 'tls',
        tlsSettings: { serverName: '' },
        xhttpSettings: xhttp,
      },
      null,
      2,
    )
  }
  // The REALITY combinations: VLESS / Trojan over TCP, gRPC or
  // XHTTP. The stream differs only in the network + the
  // transport settings; the realitySettings are shared.
  const host = simpleDestHost(f)
  const stream: {
    network: string
    security: string
    realitySettings: {
      dest: string
      serverNames: string[]
      privateKey: string
      publicKey: string
      shortId: string
      fingerprint: string
      spiderX?: string
    }
    grpcSettings?: { serviceName: string }
    xhttpSettings?: { path: string; mode: string; host?: string }
  } = {
    network: f.transport,
    security: 'reality',
    realitySettings: {
      dest: `${host}:443`,
      serverNames: [host],
      privateKey: f.privateKey,
      publicKey: f.publicKey,
      shortId: f.shortId,
      fingerprint: f.fingerprint,
    },
  }
  // spiderX (ADR-023): only when set — an empty value must not
  // appear in the stored stream, so an unset spiderX keeps the
  // inbound byte-identical to before.
  if (f.spiderX.trim()) stream.realitySettings.spiderX = f.spiderX.trim()
  if (f.transport === 'grpc') {
    stream.grpcSettings = { serviceName: f.grpcServiceName.trim() || 'grpc' }
  }
  if (f.transport === 'xhttp') {
    const xhttp: { path: string; mode: string; host?: string } = {
      path: f.xhttpPath.trim() || '/xhttp',
      mode: f.xhttpMode,
    }
    if (f.xhttpHost.trim()) xhttp.host = f.xhttpHost.trim()
    stream.xhttpSettings = xhttp
  }
  return JSON.stringify(stream, null, 2)
}

/** Build the settings JSON for a simple form. Shadowsocks carries the
 * method and (for SS2022) the server key; VLESS / Trojan / VMess /
 * Hysteria2 carry only the empty clients template — membership is
 * merged from the clients table at apply time. */
function buildSimpleSettings(f: SimpleForm): string {
  if (f.protocol === 'socks5') {
    return JSON.stringify({ auth: 'password', accounts: [] }, null, 2)
  }
  if (f.protocol === 'shadowsocks') {
    const obj: { method: string; password?: string; clients: unknown[] } = {
      method: f.ssMethod,
      clients: [],
    }
    if (f.ssPassword) obj.password = f.ssPassword
    return JSON.stringify(obj, null, 2)
  }
  if (f.protocol === 'trojan' || f.protocol === 'vmess' || f.protocol === 'hysteria2') {
    return JSON.stringify({ clients: [] }, null, 2)
  }
  return JSON.stringify({ clients: [], decryption: 'none' }, null, 2)
}

/** Parse a stored inbound back into the simple form, or null when it
 * was not built from the simple template (expert JSON with extra
 * fields, baked-in clients, non-TCP network, ...). Those inbounds can
 * only be edited in expert mode, so a simple edit can never clobber
 * expert handiwork. */
function parseSimpleInbound(ib: Inbound, nodeName: string): SimpleForm | null {
  try {
    const settings = JSON.parse(ib.settings) as {
      clients?: unknown[]
      method?: string
      password?: string
      decryption?: string
      security?: string
    }
    const stream = JSON.parse(ib.stream_settings) as {
      network?: string
      security?: string
      realitySettings?: {
        dest?: string
        serverNames?: string[]
        privateKey?: string
        publicKey?: string
        shortId?: string
        fingerprint?: string
        spiderX?: string
      }
      wsSettings?: {
        path?: string
        host?: string
        headers?: { Host?: string }
      }
      grpcSettings?: {
        serviceName?: string
      }
      xhttpSettings?: {
        path?: string
        mode?: string
        host?: string
        headers?: { Host?: string }
      }
      tlsSettings?: {
        serverName?: string
        alpn?: string[]
      }
    }
    if (settings && typeof settings !== 'object') return null
    if (settings?.clients && settings.clients.length > 0) return null
    const base: SimpleForm = { ...emptySimpleForm, port: String(ib.port), name: nodeName, group: ib.group ?? '', billingMultiplier: String(ib.billing_multiplier ?? 1) }
    if (ib.protocol === 'shadowsocks') {
      // SS: settings carry method (+ server key for SS2022), the
      // stream is plain TCP. The server key must survive the edit —
      // it is kept in the form (never shown) and sent back verbatim.
      if (stream?.network !== 'tcp') return null
      if (typeof settings?.method !== 'string' || !SS_METHODS.includes(settings.method)) return null
      if (stream?.security && stream.security !== 'none') return null
      return { ...base, protocol: 'shadowsocks', ssMethod: settings.method, ssPassword: settings.password ?? '' }
    }
    if (ib.protocol === 'hysteria2') {
      // TLS over UDP on the panel domain's certificate (ADR-014 §4):
      // the stored serverName is empty (= panel domain), the stream
      // carries nothing else to edit.
      if (stream?.network !== 'hysteria' || stream?.security !== 'tls') return null
      return { ...base, protocol: 'hysteria2' }
    }
    if (ib.protocol === 'socks5') {
      // SOCKS5 (ADR-019): plain TCP, no security, accounts merged
      // from the clients table at apply time — the stored template
      // is just auth + an empty accounts list.
      if (stream?.network !== 'tcp') return null
      if (stream?.security && stream.security !== 'none') return null
      return { ...base, protocol: 'socks5' }
    }
    if (ib.protocol === 'vmess') {
      // TCP or WS; the cipher stays the server default (aes-128-gcm)
      // unless an expert changed it — a non-default cipher makes
      // this an expert inbound (the simple form has no cipher field).
      if (stream?.network !== 'tcp' && stream?.network !== 'ws') return null
      if (settings?.security && settings.security !== 'aes-128-gcm') return null
      if (stream?.network === 'tcp' && stream?.security === 'tls') {
        // VMess + TCP + TLS (ADR-019): plain TLS on the panel
        // domain's certificate (stored serverName empty = panel
        // domain); a non-empty serverName is an expert inbound.
        if (stream.tlsSettings?.serverName) return null
        return { ...base, protocol: 'vmess', vmessNetwork: 'tcp', vmessSecurity: 'tls' }
      }
      if (stream?.security === 'tls') return null
      if (stream?.network === 'ws') {
        return {
          ...base,
          protocol: 'vmess',
          vmessNetwork: 'ws',
          wsPath: stream.wsSettings?.path ?? '/vmess',
          wsHost: stream.wsSettings?.headers?.Host ?? '',
        }
      }
      return { ...base, protocol: 'vmess', vmessNetwork: 'tcp' }
    }
    if (ib.protocol === 'vless' && stream?.network === 'ws' && stream?.security === 'tls') {
      // VLESS + WS + TLS (ADR-019): plain TLS on the panel
      // domain's certificate; the ws host rides top-level.
      if (stream.tlsSettings?.serverName) return null
      return {
        ...base,
        protocol: 'vless',
        transport: 'ws',
        wsPath: stream.wsSettings?.path ?? '/vless',
        wsHost: stream.wsSettings?.host ?? stream.wsSettings?.headers?.Host ?? '',
      }
    }
    if (ib.protocol === 'trojan' && stream?.security === 'tls') {
      // Trojan + TLS (ADR-014 §4): plain TLS on the panel domain's
      // certificate, no dest, no keypair.
      if (stream?.network !== 'tcp') return null
      return { ...base, protocol: 'trojan', trojanSecurity: 'tls' }
    }
    if (stream?.network === 'grpc' && stream?.security === 'reality') {
      // VLESS / Trojan + gRPC + REALITY (ADR-019): the reality
      // settings are the same as the TCP case, plus the service
      // name.
      if (ib.protocol !== 'vless' && ib.protocol !== 'trojan') return null
      const r = stream.realitySettings
      if (!r || typeof r.dest !== 'string' || !Array.isArray(r.serverNames) || !r.privateKey || !r.publicKey || !r.shortId) return null
      if (ib.protocol === 'vless' && settings?.decryption !== 'none') return null
      if (ib.protocol === 'trojan' && settings?.decryption) return null
      const host = String(r.serverNames[0] ?? r.dest).split(':')[0]
      const preset = DEST_PRESETS.includes(host) ? host : 'custom'
      return {
        ...base,
        protocol: ib.protocol,
        transport: 'grpc',
        grpcServiceName: stream.grpcSettings?.serviceName ?? 'grpc',
        destPreset: preset,
        destCustom: preset === 'custom' ? host : '',
        fingerprint: r.fingerprint || 'chrome',
        privateKey: r.privateKey,
        publicKey: r.publicKey,
        shortId: r.shortId,
        spiderX: r.spiderX ?? '',
      }
    }
    if (stream?.network === 'xhttp' && ib.protocol === 'vless') {
      // VLESS + XHTTP + REALITY / TLS (ADR-019).
      const xh = stream.xhttpSettings
      if (!xh || typeof xh.path !== 'string' || !xh.path.startsWith('/')) return null
      if (xh.mode && !['auto', 'packet-up', 'stream-up', 'stream-one'].includes(xh.mode)) return null
      if (stream.security === 'tls') {
        if (stream.tlsSettings?.serverName) return null
        return {
          ...base,
          protocol: 'vless',
          transport: 'xhttp',
          vlessSecurity: 'tls',
          xhttpPath: xh.path,
          xhttpMode: (xh.mode ?? 'auto') as SimpleForm['xhttpMode'],
          xhttpHost: xh.host ?? xh.headers?.Host ?? '',
        }
      }
      if (stream.security !== 'reality') return null
      const r = stream.realitySettings
      if (!r || typeof r.dest !== 'string' || !Array.isArray(r.serverNames) || !r.privateKey || !r.publicKey || !r.shortId) return null
      if (settings?.decryption !== 'none') return null
      const host = String(r.serverNames[0] ?? r.dest).split(':')[0]
      const preset = DEST_PRESETS.includes(host) ? host : 'custom'
      return {
        ...base,
        protocol: 'vless',
        transport: 'xhttp',
        vlessSecurity: 'reality',
        xhttpPath: xh.path,
        xhttpMode: (xh.mode ?? 'auto') as SimpleForm['xhttpMode'],
        xhttpHost: xh.host ?? xh.headers?.Host ?? '',
        destPreset: preset,
        destCustom: preset === 'custom' ? host : '',
        fingerprint: r.fingerprint || 'chrome',
        privateKey: r.privateKey,
        publicKey: r.publicKey,
        shortId: r.shortId,
        spiderX: r.spiderX ?? '',
      }
    }
    if (stream?.network !== 'tcp') return null
    if (ib.protocol !== 'vless' && ib.protocol !== 'trojan') return null
    if (stream?.security !== 'reality') return null
    const r = stream.realitySettings
    if (!r || typeof r.dest !== 'string' || !Array.isArray(r.serverNames) || !r.privateKey || !r.publicKey || !r.shortId) return null
    if (ib.protocol === 'vless' && settings?.decryption !== 'none') return null
    if (ib.protocol === 'trojan' && settings?.decryption) return null
    const host = String(r.serverNames[0] ?? r.dest).split(':')[0]
    const preset = DEST_PRESETS.includes(host) ? host : 'custom'
    return {
      ...base,
      protocol: ib.protocol,
      destPreset: preset,
      destCustom: preset === 'custom' ? host : '',
      fingerprint: r.fingerprint || 'chrome',
      privateKey: r.privateKey,
      publicKey: r.publicKey,
      shortId: r.shortId,
      spiderX: r.spiderX ?? '',
    }
  } catch {
    return null
  }
}

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    try {
      const ta = document.createElement('textarea')
      ta.value = text
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      const ok = document.execCommand('copy')
      document.body.removeChild(ta)
      return ok
    } catch {
      return false
    }
  }
}

interface InboundForm {
  protocol: string
  port: string
  name: string
  group: string
  settings: string
  stream: string
  // Node rate (ADR-025), as above.
  billingMultiplier: string
}

const emptyForm: InboundForm = { protocol: 'vless', port: '443', name: '', group: '', settings: DEFAULT_SETTINGS, stream: DEFAULT_STREAM, billingMultiplier: '1' }

function syncBadge(s: Inbound['sync_status'], detail?: string) {
  if (s === 'pending') return <span className="badge badge-warn">待下发到 Xray</span>
  if (s === 'syncing') return <span className="badge badge-warn">下发中…</span>
  // Synced with the empty config (ADR-003): the apply worked, but the
  // inbound is stopped because it has no active clients. Show it as
  // "已停服", never as a failure — the port is intentionally not
  // listening, and re-granting a user restores service automatically.
  if (s === 'synced' && detail?.startsWith('empty:')) {
    return <span className="badge badge-warn">无有效用户，已停服</span>
  }
  if (s === 'synced') return <span className="badge badge-ok">已同步</span>
  return <span className="badge badge-bad">下发失败</span>
}

/** True when the inbound is synced on the empty config (ADR-003):
 * no active clients, Xray is not listening on its port. */
function isEmptyStopped(ib: Inbound) {
  return ib.sync_status === 'synced' && (ib.sync_detail?.startsWith('empty:') ?? false)
}

/** Validate the two JSON blobs the way the backend does (write.go
 * validateInbound), so the user gets the reason before submitting.
 * The checks branch on the protocol: VLESS / Trojan need REALITY
 * (or TLS for Trojan), VMess needs TCP/WS, Hysteria2 needs TLS over
 * the hysteria network, Shadowsocks needs a supported method and
 * plain TCP. */
function validateForm(f: InboundForm): string | null {
  const mult = Number(f.billingMultiplier)
  if (Number.isNaN(mult) || mult < 0.1 || mult > 100) return '节点倍率必须是 0.1–100 的数字'
  const port = Number(f.port)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return '端口必须是 1–65535 的整数'
  if (f.protocol !== 'vless' && f.protocol !== 'trojan' && f.protocol !== 'shadowsocks' && f.protocol !== 'vmess' && f.protocol !== 'hysteria2' && f.protocol !== 'socks5') {
    return '协议只支持 vless / trojan / shadowsocks / vmess / hysteria2 / socks5'
  }
  let settings: {
    method?: string
    password?: string
    security?: string
    auth?: string
    clients?: { password?: string; method?: string }[]
  }
  try {
    settings = JSON.parse(f.settings)
  } catch {
    return 'settings 不是合法 JSON'
  }
  if (typeof settings !== 'object' || settings === null || Array.isArray(settings)) {
    return 'settings 必须是 JSON 对象'
  }
  if (f.protocol === 'shadowsocks') {
    if (!settings.method) return 'Shadowsocks 的 settings.method 必填（如 2022-blake3-aes-256-gcm）'
    if (!SS_METHODS.includes(settings.method)) return `不支持的 Shadowsocks 方法：${settings.method}`
    if (settings.method.startsWith('2022-') && !settings.password) {
      return 'SS2022 的 settings.password 必填（服务端密钥，定长 base64）'
    }
    return null
  }
  if (f.protocol === 'socks5' && settings.auth && settings.auth !== 'password') {
    // SOCKS5 (ADR-019): plain TCP, no security; settings carry
    // auth + the accounts template (merged from clients at
    // apply time, so the template is empty). The stream check
    // below (network tcp, no security) still runs.
    return 'SOCKS5 的 settings.auth 必须是 "password"'
  }
  let stream: {
    network?: string
    security?: string
    realitySettings?: {
      dest?: string
      serverNames?: string[]
      privateKey?: string
      publicKey?: string
      shortId?: string
      spiderX?: string
    }
    wsSettings?: {
      path?: string
      host?: string
      headers?: { Host?: string }
    }
    grpcSettings?: {
      serviceName?: string
    }
    xhttpSettings?: {
      path?: string
      mode?: string
      host?: string
      headers?: { Host?: string }
    }
    tlsSettings?: {
      serverName?: string
      alpn?: string[]
    }
  }
  try {
    stream = JSON.parse(f.stream)
  } catch {
    return 'stream_settings 不是合法 JSON'
  }
  if (typeof stream !== 'object' || stream === null || Array.isArray(stream)) {
    return 'stream_settings 必须是 JSON 对象'
  }
  if (f.protocol === 'vmess') {
    if (stream.network !== 'tcp' && stream.network !== 'ws') return 'VMess 只支持 tcp / ws（stream_settings.network）'
    if (settings.security && !['auto', 'none', 'zero', 'aes-128-gcm', 'chacha20-poly1305'].includes(settings.security)) {
      return `不支持的 VMess 加密方式：${settings.security}`
    }
    if (stream.security && stream.security !== 'none' && stream.security !== 'tls') {
      return 'VMess 只支持明文或 TLS（stream_settings.security 必须是 "tls" 或留空）'
    }
    if (stream.security === 'tls') {
      // VMess + TCP + TLS (ADR-019): plain TLS on the panel
      // domain's certificate. serverName 留空即面板域名；自定义
      // 域名不支持。
      if (stream.network !== 'tcp') return 'VMess + TLS 只支持 TCP（WS + TLS 不提供）'
      if (!stream.tlsSettings) return 'VMess + TLS 的 stream_settings.tlsSettings 必填'
      if (stream.tlsSettings.serverName) return 'TLS 只支持面板域名（tlsSettings.serverName 留空即面板域名，自定义域名不支持）'
    }
    return null
  }
  if (f.protocol === 'hysteria2') {
    if (stream.network !== 'hysteria') return 'Hysteria2 的 stream_settings.network 必须是 "hysteria"'
    if (stream.security !== 'tls') return 'Hysteria2 只支持 TLS（stream_settings.security 必须是 "tls"）'
    if (!stream.tlsSettings) return 'Hysteria2 的 stream_settings.tlsSettings 必填（serverName 留空即面板域名）'
    return null
  }
  if (f.protocol === 'socks5') {
    if (stream.network !== 'tcp') return 'SOCKS5 只支持 TCP（stream_settings.network 必须是 "tcp"）'
    if (stream.security && stream.security !== 'none') return 'SOCKS5 不支持加密（stream_settings.security 必须留空）'
    return null
  }
  if (stream.security === 'tls') {
    // TLS combinations (ADR-014 §4, ADR-019): plain TLS on the
    // panel domain's certificate. serverName 留空即面板域名；
    // 自定义域名不支持。
    if (!stream.tlsSettings) return 'TLS 的 stream_settings.tlsSettings 必填'
    if (stream.tlsSettings.serverName) return 'TLS 只支持面板域名（tlsSettings.serverName 留空即面板域名，自定义域名不支持）'
    if (f.protocol === 'trojan') {
      if (stream.network !== 'tcp') return 'Trojan + TLS 只支持 TCP'
      return null
    }
    if (f.protocol === 'vless') {
      if (stream.network === 'ws') {
        if (!stream.wsSettings?.path?.startsWith('/')) return 'VLESS + WS + TLS 的 wsSettings.path 必填（以 / 开头）'
        return null
      }
      if (stream.network === 'xhttp') {
        const xhErr = checkXHTTP(stream)
        if (xhErr) return xhErr
        return null
      }
      return 'VLESS + TLS 只支持 WS 或 XHTTP（TCP + TLS 不提供）'
    }
    return '只有 Trojan / VLESS 支持 TLS'
  }
  if (stream.security !== 'reality') return 'VLESS / Trojan 只支持 reality 或 tls（TLS 需要面板域名证书，须开启 ACME）'
  // REALITY combinations (ADR-019): VLESS over TCP / gRPC /
  // XHTTP, Trojan over TCP / gRPC.
  if (f.protocol === 'vless') {
    if (stream.network !== 'tcp' && stream.network !== 'grpc' && stream.network !== 'xhttp') {
      return 'VLESS + REALITY 只支持 tcp / grpc / xhttp（stream_settings.network）'
    }
  } else if (f.protocol === 'trojan') {
    if (stream.network !== 'tcp' && stream.network !== 'grpc') {
      return 'Trojan + REALITY 只支持 tcp / grpc（stream_settings.network）'
    }
  } else {
    return '只有 VLESS / Trojan 支持 REALITY'
  }
  if (stream.network === 'grpc' && !stream.grpcSettings?.serviceName) {
    return 'gRPC 的 stream_settings.grpcSettings.serviceName 必填'
  }
  if (stream.network === 'xhttp') {
    const xhErr = checkXHTTP(stream)
    if (xhErr) return xhErr
  }
  const r = stream.realitySettings
  if (!r) return 'stream_settings.realitySettings 必填'
  if (!r.dest) return 'realitySettings.dest 必填（回落目标，如 www.example.com:443）'
  if (!r.serverNames?.[0]) return 'realitySettings.serverNames 至少填一个 SNI'
  if (!r.privateKey || r.privateKey.includes('请填入')) return 'realitySettings.privateKey 必填，请用 `xray x25519` 生成密钥对'
  if (!r.publicKey || r.publicKey.includes('请填入')) return 'realitySettings.publicKey 必填，请用 `xray x25519` 生成密钥对'
  if (!r.shortId) return 'realitySettings.shortId 必填（Xray 要求非空 shortIds，如 "a1b2c3d4"，8 位十六进制）'
  if (r.spiderX && !r.spiderX.startsWith('/')) return 'realitySettings.spiderX 必须是 / 开头的路径（如 /），留空则不设置'
  return null
}

/** XHTTP transport field check shared by the TLS and REALITY
 * branches above: path must start with /, mode must be one of the
 * four Xray modes. */
function checkXHTTP(stream: {
  xhttpSettings?: { path?: string; mode?: string }
}): string | null {
  const xh = stream.xhttpSettings
  if (!xh?.path?.startsWith('/')) return 'XHTTP 的 stream_settings.xhttpSettings.path 必填（以 / 开头，如 /xhttp）'
  if (xh.mode && !['auto', 'packet-up', 'stream-up', 'stream-one'].includes(xh.mode)) {
    return `不支持的 XHTTP 模式：${xh.mode}（只支持 auto / packet-up / stream-up / stream-one）`
  }
  return null
}

/** The simple-mode fields, shared by the create and edit forms. The
 * parent owns the form state and the keypair / port-check / probe
 * calls; this only renders. */
function SimpleInboundFields(props: {
  form: SimpleForm
  setForm: (f: SimpleForm) => void
  keysLoading: boolean
  onRegenKeys: () => void
  showPrivate: boolean
  setShowPrivate: (v: boolean) => void
  portCheck: PortCheckResult | null
  onPortBlur: () => void
  onUseSuggestedPort: () => void
  // randomPort is the auto-fetched random free port (ADR-023,
  // create form only): when the field still shows it, the hint
  // says so; any manual edit clears it (parent's onPortEdit).
  randomPort?: number | null
  onPortEdit?: () => void
  probeResults: Record<string, ProbeResult>
  probing: boolean
  onProbeDest: () => void
  onProbeBest: () => void
}) {
  const { form: f, setForm: setF } = props
  const host = simpleDestHost(f)
  const probe = host ? props.probeResults[`${host}:443`] : undefined
  const isSS = f.protocol === 'shadowsocks'
  const isSocks5 = f.protocol === 'socks5'
  const isTrojan = f.protocol === 'trojan'
  const isVmess = f.protocol === 'vmess'
  const isHy2 = f.protocol === 'hysteria2'
  const isTLS = simpleIsTLS(f)
  const isReality = simpleIsReality(f)
  return (
    <>
      <label className="field">
        <span>协议 *</span>
        <select
          value={f.protocol}
          onChange={(e) => {
            // Switching protocol resets the transport to a legal
            // default for the new protocol (ADR-019): the simple
            // form only ever offers legal combinations, so a stale
            // transport from the old protocol can never survive.
            const protocol = e.target.value as SimpleForm['protocol']
            setF({ ...f, protocol, transport: 'tcp', vlessSecurity: 'reality', trojanSecurity: 'reality', vmessSecurity: '', vmessNetwork: 'tcp' })
          }}
        >
          <option value="vless">VLESS（TCP / WS / gRPC / XHTTP）</option>
          <option value="trojan">Trojan（TCP / gRPC）</option>
          <option value="vmess">VMess（TCP / WebSocket / TLS）</option>
          <option value="hysteria2">Hysteria2（UDP + TLS）</option>
          <option value="shadowsocks">Shadowsocks（TCP）</option>
          <option value="socks5">SOCKS5（TCP，无加密）</option>
        </select>
        <small>
          {isSS
            ? 'Shadowsocks 不用域名和密钥：只选加密方法，服务器自动生成密钥。'
            : isSocks5
              ? 'SOCKS5：无加密、无 TLS，客户端凭据是面板用户名 + 每用户密码；只填端口即可。'
              : isVmess
                ? 'VMess：客户端凭据是 UUID，默认 aes-128-gcm；WebSocket 传输可填路径和 Host（走 CDN / 反代时用），TCP 可开 TLS（面板域名证书）。'
                : isHy2
                  ? 'Hysteria2：UDP + TLS，凭据是密码；用面板域名的 ACME 证书，须已开启 ACME。无混淆、无端口跳跃。'
                  : isTrojan && f.trojanSecurity === 'tls'
                    ? 'Trojan + TLS：用面板域名的 ACME 证书（须已开启 ACME），不用 REALITY 域名和密钥对。'
                    : isTrojan && f.transport === 'grpc'
                      ? 'Trojan + gRPC + REALITY：和 VLESS 一样的 REALITY 配置，只是客户端凭据是密码而不是 UUID；gRPC 服务名默认 grpc。'
                      : isTrojan
                        ? 'Trojan + REALITY：和 VLESS 一样的 REALITY 配置，只是客户端凭据是密码而不是 UUID。'
                        : f.transport === 'ws'
                          ? 'VLESS + WS + TLS：WebSocket 走 443 常见端口，用面板域名的 ACME 证书（须已开启 ACME）；路径和 Host 可走 CDN / 反代。'
                          : f.transport === 'grpc'
                            ? 'VLESS + gRPC + REALITY：客户端凭据是 UUID，gRPC 服务名默认 grpc。'
                            : f.transport === 'xhttp'
                              ? 'VLESS + XHTTP：新一代 HTTP 传输，可走 CDN / 反代；REALITY 用域名 + 密钥对，TLS 用面板域名证书（须开启 ACME）。'
                              : 'VLESS + REALITY：客户端凭据是 UUID，订阅里最常用。'}
        </small>
      </label>
      {isTrojan && f.transport === 'tcp' && (
        <label className="field">
          <span>Trojan 安全层 *</span>
          <select value={f.trojanSecurity} onChange={(e) => setF({ ...f, trojanSecurity: e.target.value as 'reality' | 'tls' })}>
            <option value="reality">REALITY（域名 + 密钥对）</option>
            <option value="tls">TLS（面板域名证书，须开启 ACME）</option>
          </select>
        </label>
      )}
      {f.protocol === 'vless' && (
        <label className="field">
          <span>传输 *</span>
          <select value={f.transport} onChange={(e) => setF({ ...f, transport: e.target.value as SimpleForm['transport'] })}>
            <option value="tcp">TCP + REALITY（Vision，最常用）</option>
            <option value="ws">WebSocket + TLS（可走 CDN / 反代）</option>
            <option value="grpc">gRPC + REALITY</option>
            <option value="xhttp">XHTTP + REALITY / TLS（新一代 HTTP 传输）</option>
          </select>
          <small>只列出 VLESS 的合法组合：非法组合（如 WS + REALITY）根本选不出来。</small>
        </label>
      )}
      {isTrojan && (
        <label className="field">
          <span>传输 *</span>
          <select value={f.transport} onChange={(e) => setF({ ...f, transport: e.target.value as SimpleForm['transport'] })}>
            <option value="tcp">TCP（REALITY 或 TLS）</option>
            <option value="grpc">gRPC + REALITY</option>
          </select>
          <small>只列出 Trojan 的合法组合：gRPC 只配 REALITY，WS / XHTTP 不提供。</small>
        </label>
      )}
      {f.protocol === 'vless' && f.transport === 'xhttp' && (
        <label className="field">
          <span>XHTTP 安全层 *</span>
          <select value={f.vlessSecurity} onChange={(e) => setF({ ...f, vlessSecurity: e.target.value as 'reality' | 'tls' })}>
            <option value="reality">REALITY（域名 + 密钥对）</option>
            <option value="tls">TLS（面板域名证书，须开启 ACME）</option>
          </select>
        </label>
      )}
      {isVmess && (
        <>
          <label className="field">
            <span>传输 *</span>
            <select value={f.vmessNetwork} onChange={(e) => setF({ ...f, vmessNetwork: e.target.value as 'tcp' | 'ws' })}>
              <option value="tcp">TCP（直连）</option>
              <option value="ws">WebSocket（可走 CDN / 反代）</option>
            </select>
          </label>
          {f.vmessNetwork === 'tcp' && (
            <label className="field">
              <span>安全层 *</span>
              <select value={f.vmessSecurity} onChange={(e) => setF({ ...f, vmessSecurity: e.target.value as '' | 'tls' })}>
                <option value="">明文（默认）</option>
                <option value="tls">TLS（面板域名证书，须开启 ACME）</option>
              </select>
              <small>VMess + TLS 只提供 TCP；WS + TLS 不提供。</small>
            </label>
          )}
        </>
      )}
      <label className="field">
        <span>端口 *</span>
        <input
          type="number"
          min={1}
          max={65535}
          value={f.port}
          onChange={(e) => {
            setF({ ...f, port: e.target.value })
            props.onPortEdit?.()
          }}
          onBlur={props.onPortBlur}
          required
        />
        {props.randomPort !== null && props.randomPort !== undefined && Number(f.port) === props.randomPort && (
          <small>随机空闲端口（新建默认），可改回 443 或任意端口。</small>
        )}
        {props.portCheck && Number(f.port) === props.portCheck.port && props.portCheck.in_use && (
          <small style={{ color: '#b45309' }}>
            端口 {props.portCheck.port} {props.portCheck.reason || '已被该服务器上的另一个入站占用'}。
            {props.portCheck.suggested_port > 0 && (
              <>
                {' '}
                <button type="button" className="btn btn-ghost btn-sm" onClick={props.onUseSuggestedPort}>
                  改用建议端口 {props.portCheck.suggested_port}
                </button>
              </>
            )}
          </small>
        )}
        {props.portCheck && Number(f.port) === props.portCheck.port && !props.portCheck.in_use && (
          <small>端口可用。</small>
        )}
      </label>
      <label className="field">
        <span>节点展示名</span>
        <input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="留空则自动生成，如 启明-443" />
      </label>
      <label className="field">
        <span>分组</span>
        <input
          value={f.group}
          onChange={(e) => setF({ ...f, group: e.target.value })}
          placeholder="留空为未分组，如 香港 / 美国 / 家宽"
          maxLength={64}
        />
        <small>自由填写的分组标签；入站列表和探针页可以按分组筛选。改分组不触发下发。</small>
      </label>
      <label className="field">
        <span>节点倍率（0.1–100）</span>
        <input
          type="number"
          min={0.1}
          max={100}
          step="any"
          value={f.billingMultiplier}
          onChange={(e) => setF({ ...f, billingMultiplier: e.target.value })}
        />
        <small>计费流量 =（上行 + 下行）× 套餐方向倍率 × 此倍率。改倍率只影响之后产生的流量，不重算历史，也不触发下发。</small>
      </label>
      {isSS && (
        <label className="field">
          <span>加密方法 *</span>
          <select value={f.ssMethod} onChange={(e) => setF({ ...f, ssMethod: e.target.value })}>
            {SS_METHODS.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>
          <small>
            默认 2022-blake3-aes-256-gcm（SS2022，最新客户端都支持）；传统方法 aes-256-gcm 等兼容老客户端。
            密钥由服务器自动生成：SS2022 是定长密钥，每用户一把；传统方法是每用户一个随机密码。
          </small>
        </label>
      )}
      {isSocks5 && (
        <div className="field">
          <span>账号</span>
          <small>
            SOCKS5 不用域名、密钥和证书：只填端口。客户端用面板用户名登录，密码是每用户自动生成的密码（和 Trojan / Shadowsocks 传统方法一样）。
            注意：SOCKS5 没有 per-user 流量标识，流量统计只能按入站汇总，超量 / 到期扫描按用户不生效。
          </small>
        </div>
      )}
      {((f.protocol === 'vless' && f.transport === 'ws') || (isVmess && f.vmessNetwork === 'ws')) && (
        <>
          <label className="field">
            <span>WebSocket 路径</span>
            <input value={f.wsPath} onChange={(e) => setF({ ...f, wsPath: e.target.value })} placeholder={f.protocol === 'vless' ? '/vless' : '/vmess'} />
            <small>留空默认 {f.protocol === 'vless' ? '/vless' : '/vmess'}；反代时填反代的路径。</small>
          </label>
          <label className="field">
            <span>WebSocket Host</span>
            <input value={f.wsHost} onChange={(e) => setF({ ...f, wsHost: e.target.value })} placeholder="留空则不发 Host 头" />
            <small>走 CDN 时填 CDN 域名；直连留空。</small>
          </label>
        </>
      )}
      {(f.protocol === 'vless' || isTrojan) && f.transport === 'grpc' && (
        <label className="field">
          <span>gRPC 服务名</span>
          <input value={f.grpcServiceName} onChange={(e) => setF({ ...f, grpcServiceName: e.target.value })} placeholder="grpc" />
          <small>留空默认 grpc；客户端按 /服务名/Tun 连接。</small>
        </label>
      )}
      {f.protocol === 'vless' && f.transport === 'xhttp' && (
        <>
          <label className="field">
            <span>XHTTP 路径</span>
            <input value={f.xhttpPath} onChange={(e) => setF({ ...f, xhttpPath: e.target.value })} placeholder="/xhttp" />
            <small>留空默认 /xhttp；反代时填反代的路径。</small>
          </label>
          <label className="field">
            <span>XHTTP 模式</span>
            <select value={f.xhttpMode} onChange={(e) => setF({ ...f, xhttpMode: e.target.value as SimpleForm['xhttpMode'] })}>
              <option value="auto">auto（自动，兼容所有客户端）</option>
              <option value="packet-up">packet-up</option>
              <option value="stream-up">stream-up</option>
              <option value="stream-one">stream-one</option>
            </select>
            <small>服务端 auto 接受所有模式；一般不用改。</small>
          </label>
          <label className="field">
            <span>XHTTP Host</span>
            <input value={f.xhttpHost} onChange={(e) => setF({ ...f, xhttpHost: e.target.value })} placeholder="留空则不发 Host 头" />
            <small>走 CDN 时填 CDN 域名；直连留空。注意：SingBox 客户端没有 XHTTP 传输，XHTTP 节点不会出现在 SingBox 订阅里。</small>
          </label>
        </>
      )}
      {isTLS && (
        <div className="field">
          <span>证书</span>
          <small>使用面板域名的 ACME 证书（证书页可见），由服务器自动分发给 Xray，无需填域名和密钥。未开启 ACME 时创建会失败，请先在证书页开启。</small>
        </div>
      )}
      {isReality && (
        <>
      <label className="field">
        <span>REALITY 域名 *</span>
        <select value={f.destPreset} onChange={(e) => setF({ ...f, destPreset: e.target.value })}>
          {DEST_PRESETS.map((d) => (
            <option key={d} value={d}>
              {d}
            </option>
          ))}
          <option value="custom">自定义域名…</option>
        </select>
        {f.destPreset === 'custom' && (
          <input
            value={f.destCustom}
            onChange={(e) => setF({ ...f, destCustom: e.target.value })}
            placeholder="如 www.example.com"
            style={{ marginTop: 6 }}
          />
        )}
        <small>回落目标：别人不带正确密钥连过来时，看到的就是这个站点的真实证书。</small>
      </label>
      <div className="row">
        <button type="button" className="btn btn-ghost btn-sm" onClick={props.onProbeDest} disabled={props.probing || !host}>
          {props.probing ? '探测中…' : '探测延迟'}
        </button>
        <button type="button" className="btn btn-ghost btn-sm" onClick={props.onProbeBest} disabled={props.probing}>
          {props.probing ? '探测中…' : '自动选延迟最低的域名'}
        </button>
        {probe && (
          <small>{probe.ok ? `当前域名延迟约 ${probe.latency_ms}ms` : `当前域名探测失败：${probe.error ?? '无法连通'}`}</small>
        )}
      </div>
      <label className="field">
        <span>指纹</span>
        <select value={f.fingerprint} onChange={(e) => setF({ ...f, fingerprint: e.target.value })}>
          {FINGERPRINTS.map((fp) => (
            <option key={fp} value={fp}>
              {fp}
            </option>
          ))}
        </select>
        <small>客户端握手时模拟的浏览器指纹，一般不用改。</small>
      </label>
      <label className="field">
        <span>REALITY 公钥</span>
        <input value={f.publicKey} readOnly placeholder="正在生成…" />
        <small>由服务器自动生成，创建后保存在入站里；订阅里的公钥就是它。</small>
      </label>
      <label className="field">
        <span>REALITY 私钥</span>
        <input type={props.showPrivate ? 'text' : 'password'} value={f.privateKey} readOnly placeholder="正在生成…" />
        <small>由服务器自动生成，保存在入站里，不要发给别人。</small>
      </label>
      <label className="field">
        <span>Short ID</span>
        <input value={f.shortId} readOnly placeholder="正在生成…" />
      </label>
      <label className="field">
        <span>SpiderX 路径（可选）</span>
        <input value={f.spiderX} onChange={(e) => setF({ ...f, spiderX: e.target.value })} placeholder="留空则不设置，如 /" />
        <small>
          REALITY 伪装路径：握手时假装爬取的路径。留空不设置；填了须以 / 开头。订阅里只有新版 Mihomo（Clash）和
          vless:// / trojan:// 链接带这个值；SingBox 没有对应字段，会忽略它——节点照样能连，只是不发 spider 路径。
        </small>
      </label>
      <div className="row">
        <button type="button" className="btn btn-ghost btn-sm" onClick={props.onRegenKeys} disabled={props.keysLoading}>
          {props.keysLoading ? '生成中…' : '重新生成密钥'}
        </button>
        <button type="button" className="btn btn-ghost btn-sm" onClick={() => props.setShowPrivate(!props.showPrivate)}>
          {props.showPrivate ? '隐藏私钥' : '显示私钥'}
        </button>
      </div>
        </>
      )}
    </>
  )
}

export default function InboundsPage({ onAuthError }: { onAuthError: () => void }) {
  const [inbounds, setInbounds] = useState<Inbound[]>([])
  const [nodes, setNodes] = useState<Record<number, Node[]>>({})
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [showCreate, setShowCreate] = useState(false)
  const [form, setForm] = useState<InboundForm>(emptyForm)
  const [formErr, setFormErr] = useState('')
  const [saving, setSaving] = useState(false)
  const [editing, setEditing] = useState<Inbound | null>(null)
  const [editForm, setEditForm] = useState<InboundForm>(emptyForm)
  const [editErr, setEditErr] = useState('')
  const [notice, setNotice] = useState('')
  // The inbound a manual apply is currently running for (per-row
  // button spinner). Auto-apply needs no button: the list refreshes
  // itself while any inbound is pending/syncing (see below).
  const [applyingId, setApplyingId] = useState<number | null>(null)
  // Servers for the filter + create form. serverId is null until the
  // list arrives; the local server is the default filter.
  const [servers, setServers] = useState<Server[]>([])
  const [serverId, setServerId] = useState<number | null>(null)
  // Group filter (ADR-015): 'all' = every group, '' = ungrouped,
  // otherwise the exact group label. Client-side: the list is small
  // and the filter chips must stay stable while filtering.
  const [groupFilter, setGroupFilter] = useState<string>('all')
  const [formServerId, setFormServerId] = useState<number | null>(null)
  // 列表工具栏：客户端搜索（节点名 / 端口 / 协议 / 分组）+ 同步状态
  // 筛选 + 排序。只影响展示；拖动排序在筛选或排序激活时暂停
  // （拖的是完整列表的子集会写坏顺序，见 canDrag）。
  const [listSearch, setListSearch] = useState('')
  const [syncFilter, setSyncFilter] = useState<'all' | 'synced' | 'pending' | 'syncing' | 'failed' | 'stopped'>('all')
  const [sortKey, setSortKey] = useState<'port' | 'traffic' | null>(null)
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc')

  // --- simple mode state ---
  // 'simple' is the default: no JSON, no command line. 'expert' is
  // the old two-JSON-blob form, kept for debugging and hand-tuned
  // inbounds.
  const [mode, setMode] = useState<'simple' | 'expert'>('simple')
  const [simpleForm, setSimpleForm] = useState<SimpleForm>(emptySimpleForm)
  const [editMode, setEditMode] = useState<'simple' | 'expert'>('simple')
  const [editSimpleForm, setEditSimpleForm] = useState<SimpleForm>(emptySimpleForm)
  const [keysLoading, setKeysLoading] = useState(false)
  const [showPrivate, setShowPrivate] = useState(false)
  const [portCheck, setPortCheck] = useState<PortCheckResult | null>(null)
  const [probeResults, setProbeResults] = useState<Record<string, ProbeResult>>({})
  const [probing, setProbing] = useState(false)
  const [pings, setPings] = useState<Record<number, InboundPing>>({})
  const [copiedId, setCopiedId] = useState<number | null>(null)
  // Random-port default (ADR-023): the port suggest-port returned
  // when the simple create form opened; shown as a hint while the
  // field still holds it, cleared by any manual edit or submit.
  const [randomPort, setRandomPort] = useState<number | null>(null)
  // Drag-to-reorder (ADR-023): the dragged row + the row it would
  // land before (null = the end). Only with the "all groups"
  // filter — a filtered list is a subset, and persisting a subset
  // order would corrupt the rest.
  const [dragId, setDragId] = useState<number | null>(null)
  const [dropIndex, setDropIndex] = useState<number | null>(null)
  const [reordering, setReordering] = useState(false)
  // Cross-server clone / move (ADR-017): the inbound + kind being
  // moved/copied, and the target server picked in the inline panel.
  // The panel only offers other servers — same-server clone is the
  // existing「克隆」button.
  const [crossOp, setCrossOp] = useState<{ ib: Inbound; kind: 'clone' | 'move' } | null>(null)
  const [crossTarget, setCrossTarget] = useState<number | null>(null)
  const [crossBusy, setCrossBusy] = useState(false)
  // Tunnel inbounds (ADR-024): a raw TCP (+ optional UDP)
  // forwarder (dokodemo-door) with no node, no clients and no
  // subscription. Managed in their own section below, not in the
  // serving-inbound table.
  const [showTunnelCreate, setShowTunnelCreate] = useState(false)
  const [tunnelPort, setTunnelPort] = useState('')
  const [tunnelAddress, setTunnelAddress] = useState('')
  const [tunnelDestPort, setTunnelDestPort] = useState('')
  const [tunnelUDP, setTunnelUDP] = useState(false)
  const [tunnelErr, setTunnelErr] = useState('')
  const [tunnelSaving, setTunnelSaving] = useState(false)

  const loadServers = async () => {
    try {
      const list = await api.get<Server[]>('/api/v1/admin/servers')
      setServers(list)
      setServerId((cur) => {
        if (cur !== null && list.some((s) => s.id === cur)) return cur
        return list.find((s) => s.is_local)?.id ?? list[0]?.id ?? null
      })
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  const load = async () => {
    if (serverId === null) return
    setLoading(true)
    setErr('')
    try {
      const list = await api.get<Inbound[]>(`/api/v1/admin/inbounds?server_id=${serverId}`)
      setInbounds(list)
      const byInbound: Record<number, Node[]> = {}
      await Promise.all(
        list.map(async (ib) => {
          try {
            byInbound[ib.id] = await api.get<Node[]>(`/api/v1/admin/inbounds/${ib.id}/nodes`)
          } catch {
            byInbound[ib.id] = []
          }
        }),
      )
      setNodes(byInbound)
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void loadServers()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useEffect(() => {
    void load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [serverId])

  // Silent refresh while anything is unsettled: after a write the
  // Master auto-applies within ~1s, so poll the list every 2s until
  // every inbound is synced or failed — no long polling, and it stops
  // by itself once the states settle.
  useEffect(() => {
    if (serverId === null) return
    if (!inbounds.some((ib) => ib.sync_status === 'pending' || ib.sync_status === 'syncing')) return
    const t = setInterval(() => {
      void (async () => {
        try {
          setInbounds(await api.get<Inbound[]>(`/api/v1/admin/inbounds?server_id=${serverId}`))
        } catch (e) {
          if (e instanceof AuthError) onAuthError()
        }
      })()
    }, 2000)
    return () => clearInterval(t)
  }, [inbounds, onAuthError, serverId])

  // Manual one-click apply (POST /api/v1/admin/inbounds/{id}/apply).
  // Also the retry for a failed inbound. The endpoint returns 409 only
  // when no desired config can be built (unparseable settings) and 500
  // when the apply failed after retries — never a fake 200 — so the
  // error text is shown as-is. A zero-client inbound applies the empty
  // config and returns 200 synced (ADR-003), not a 409.
  async function applyInbound(ib: Inbound) {
    setApplyingId(ib.id)
    setErr('')
    try {
      const updated = await api.post<Inbound>(`/api/v1/admin/inbounds/${ib.id}/apply`, {})
      setNotice(`已下发：config_version=${updated.config_version}，sync_status=${updated.sync_status}。`)
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
      await load()
    } finally {
      setApplyingId(null)
    }
  }

  // --- simple mode helpers ---

  async function genKeys(into: 'create' | 'edit') {
    setKeysLoading(true)
    try {
      const kp = await api.post<RealityKeypair>('/api/v1/admin/reality/keypair', {})
      const apply = (f: SimpleForm) => ({ ...f, privateKey: kp.private_key, publicKey: kp.public_key, shortId: kp.short_id })
      if (into === 'create') setSimpleForm(apply)
      else setEditSimpleForm(apply)
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      if (into === 'create') setFormErr(`密钥生成失败：${errText(e)}`)
      else setEditErr(`密钥生成失败：${errText(e)}`)
    } finally {
      setKeysLoading(false)
    }
  }

  function openCreate() {
    setFormServerId(serverId)
    setShowCreate((v) => !v)
    setPortCheck(null)
    setFormErr('')
    // First open in simple mode: generate a keypair so the form shows
    // the public key immediately; the user can regenerate before submit.
    if (!showCreate && mode === 'simple' && !simpleForm.privateKey) void genKeys('create')
    // Same moment, same condition: fetch one random free port as the
    // default (ADR-023). Only for a pristine form — a port the user
    // already typed is never overwritten.
    if (!showCreate && mode === 'simple' && !simpleForm.privateKey && simpleForm.port === '443') {
      void fetchRandomPort(serverId)
    }
  }

  function switchMode(m: 'simple' | 'expert') {
    setMode(m)
    setFormErr('')
    setPortCheck(null)
    if (m === 'simple' && !simpleForm.privateKey) void genKeys('create')
    if (m === 'simple' && !simpleForm.privateKey && simpleForm.port === '443') {
      void fetchRandomPort(serverId)
    }
  }

  // fetchRandomPort asks the server for one random free port
  // (GET /inbounds/suggest-port) and puts it in the simple form —
  // but only if the field is still the untouched 443 default, so a
  // slow response can never clobber a port the user typed meanwhile.
  // A failed fetch is silent: 443 stays, exactly as before.
  async function fetchRandomPort(server: number | null) {
    if (server === null) return
    try {
      const res = await api.get<SuggestPortResult>(`/api/v1/admin/inbounds/suggest-port?server_id=${server}`)
      setSimpleForm((f) => (f.port === '443' ? { ...f, port: String(res.port) } : f))
      // The hint only shows while the field still holds this port,
      // so a value that lost the race to a manual edit is harmless.
      setRandomPort(res.port)
    } catch {
      // Keep 443 — the port-check on blur still catches conflicts.
    }
  }

  async function checkPort(port: string, server: number | null) {
    const p = Number(port)
    if (!Number.isInteger(p) || p < 1 || p > 65535 || server === null) {
      setPortCheck(null)
      return
    }
    try {
      setPortCheck(await api.get<PortCheckResult>(`/api/v1/admin/inbounds/port-check?server_id=${server}&port=${p}`))
    } catch {
      setPortCheck(null)
    }
  }

  async function probeHosts(hosts: string[], into: 'create' | 'edit') {
    setProbing(true)
    try {
      const res = await api.post<{ results: ProbeResult[] }>('/api/v1/admin/reality/probe', { hosts })
      setProbeResults((cur) => {
        const next = { ...cur }
        for (const r of res.results) next[r.host] = r
        return next
      })
      return res.results
    } catch (e) {
      if (e instanceof AuthError) onAuthError()
      else if (into === 'create') setFormErr(errText(e))
      else setEditErr(errText(e))
      return []
    } finally {
      setProbing(false)
    }
  }

  async function probeBest(into: 'create' | 'edit') {
    const results = await probeHosts(DEST_PRESETS, into)
    const ok = results.filter((r) => r.ok).sort((a, b) => a.latency_ms - b.latency_ms)
    if (ok.length === 0) {
      const msg = '预设域名都探测失败，请检查服务器网络，或直接用默认域名提交。'
      if (into === 'create') setFormErr(msg)
      else setEditErr(msg)
      return
    }
    const host = ok[0].host.split(':')[0]
    const apply = (f: SimpleForm) => ({ ...f, destPreset: host, destCustom: '' })
    if (into === 'create') setSimpleForm(apply)
    else setEditSimpleForm(apply)
    setNotice(`已选延迟最低的域名：${host}（约 ${ok[0].latency_ms}ms）。`)
  }

  async function submitCreate(e: React.FormEvent) {
    e.preventDefault()
    const v = validateForm(form)
    if (v) return setFormErr(v)
    if (formServerId === null) return setFormErr('请先选择服务器')
    setSaving(true)
    setFormErr('')
    try {
      await api.post<{ inbound: Inbound }>('/api/v1/admin/inbounds', {
        server_id: formServerId,
        protocol: form.protocol,
        port: Number(form.port),
        name: form.name.trim() || undefined,
        group: form.group.trim(),
        settings: JSON.parse(form.settings),
        stream_settings: JSON.parse(form.stream),
        billing_multiplier: Number(form.billingMultiplier),
      })
      setShowCreate(false)
      setForm(emptyForm)
      setNotice('入站已创建，正在自动下发（本机约 1 秒内，远端由 Agent 下发），状态会自动刷新，无需手动跑命令。')
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setFormErr(errText(err))
    } finally {
      setSaving(false)
    }
  }

  async function submitSimpleCreate(e: React.FormEvent) {
    e.preventDefault()
    const port = Number(simpleForm.port)
    if (!Number.isInteger(port) || port < 1 || port > 65535) return setFormErr('端口必须是 1–65535 的整数')
    if (simpleIsReality(simpleForm)) {
      const host = simpleDestHost(simpleForm)
      if (!host) return setFormErr('REALITY 域名必填：选一个预设，或选自定义域名后填入')
      if (!simpleForm.privateKey || !simpleForm.publicKey || !simpleForm.shortId) {
        return setFormErr('密钥尚未生成：请稍等片刻，或点「重新生成密钥」')
      }
    }
    if (formServerId === null) return setFormErr('请先选择服务器')
    setSaving(true)
    setFormErr('')
    try {
      const body: Record<string, unknown> = {
        server_id: formServerId,
        protocol: simpleForm.protocol,
        port,
        name: simpleForm.name.trim() || undefined,
        group: simpleForm.group.trim(),
        billing_multiplier: Number(simpleForm.billingMultiplier),
      }
      if (simpleForm.protocol === 'shadowsocks') {
        body.method = simpleForm.ssMethod
      } else if (simpleForm.protocol === 'socks5') {
        // SOCKS5: only the port — no dest, no keypair, no cert.
      } else if (simpleForm.protocol === 'vmess') {
        body.network = simpleForm.vmessNetwork
        if (simpleForm.vmessSecurity === 'tls') {
          body.security = 'tls'
        } else if (simpleForm.vmessNetwork === 'ws') {
          body.ws_path = simpleForm.wsPath.trim() || '/vmess'
          if (simpleForm.wsHost.trim()) body.ws_host = simpleForm.wsHost.trim()
        }
      } else if (simpleForm.protocol === 'hysteria2') {
        // TLS on the panel-domain certificate: nothing to send.
      } else if (simpleForm.protocol === 'vless' || simpleForm.protocol === 'trojan') {
        // Transport-extension combinations (ADR-019): the transport
        // selects the combination; the server rejects the illegal
        // ones, but the form cannot produce them in the first place.
        body.transport = simpleForm.transport
        if (simpleForm.transport === 'ws') {
          body.security = 'tls'
          body.ws_path = simpleForm.wsPath.trim() || '/vless'
          if (simpleForm.wsHost.trim()) body.ws_host = simpleForm.wsHost.trim()
        } else if (simpleForm.transport === 'grpc') {
          body.security = 'reality'
          body.dest = simpleDestHost(simpleForm)
          body.fingerprint = simpleForm.fingerprint
          body.private_key = simpleForm.privateKey
          body.public_key = simpleForm.publicKey
          body.short_id = simpleForm.shortId
          body.grpc_service_name = simpleForm.grpcServiceName.trim() || 'grpc'
        } else if (simpleForm.transport === 'xhttp') {
          body.security = simpleForm.vlessSecurity
          body.xhttp_path = simpleForm.xhttpPath.trim() || '/xhttp'
          body.xhttp_mode = simpleForm.xhttpMode
          if (simpleForm.xhttpHost.trim()) body.xhttp_host = simpleForm.xhttpHost.trim()
          if (simpleForm.vlessSecurity === 'reality') {
            body.dest = simpleDestHost(simpleForm)
            body.fingerprint = simpleForm.fingerprint
            body.private_key = simpleForm.privateKey
            body.public_key = simpleForm.publicKey
            body.short_id = simpleForm.shortId
          }
        } else if (simpleForm.protocol === 'trojan' && simpleForm.trojanSecurity === 'tls') {
          body.security = 'tls'
        } else {
          body.dest = simpleDestHost(simpleForm)
          body.fingerprint = simpleForm.fingerprint
          body.private_key = simpleForm.privateKey
          body.public_key = simpleForm.publicKey
          body.short_id = simpleForm.shortId
        }
      } else {
        body.dest = simpleDestHost(simpleForm)
        body.fingerprint = simpleForm.fingerprint
        body.private_key = simpleForm.privateKey
        body.public_key = simpleForm.publicKey
        body.short_id = simpleForm.shortId
      }
      // spiderX (ADR-023): only the REALITY combinations send it;
      // the TLS / SS / VMess / Hysteria2 branches above never set
      // it, and the server ignores it outside REALITY anyway.
      if (simpleIsReality(simpleForm) && simpleForm.spiderX.trim()) {
        body.spider_x = simpleForm.spiderX.trim()
      }
      await api.post<{ inbound: Inbound }>('/api/v1/admin/inbounds/simple', body)
      setShowCreate(false)
      setSimpleForm(emptySimpleForm)
      setPortCheck(null)
      setRandomPort(null)
      setNotice('入站已创建，正在自动下发（本机约 1 秒内，远端由 Agent 下发），状态会自动刷新，无需手动跑命令。')
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setFormErr(errText(err))
    } finally {
      setSaving(false)
    }
  }

  function startEdit(ib: Inbound) {
    setEditing(ib)
    setEditErr('')
    setPortCheck(null)
    const nodeName = nodes[ib.id]?.[0]?.name ?? ''
    const simple = parseSimpleInbound(ib, nodeName)
    if (simple) {
      setEditMode('simple')
      setEditSimpleForm(simple)
    } else {
      // Not a simple-template inbound: expert mode only, so the edit
      // cannot clobber hand-tuned JSON.
      setEditMode('expert')
      setEditForm({
        protocol: ib.protocol,
        port: String(ib.port),
        name: nodeName,
        group: ib.group ?? '',
        settings: JSON.stringify(JSON.parse(ib.settings), null, 2),
        stream: JSON.stringify(JSON.parse(ib.stream_settings), null, 2),
        billingMultiplier: String(ib.billing_multiplier ?? 1),
      })
    }
  }

  async function submitEdit(e: React.FormEvent) {
    e.preventDefault()
    if (!editing) return
    const v = validateForm(editForm)
    if (v) return setEditErr(v)
    setSaving(true)
    setEditErr('')
    try {
      const updated = await api.patch<Inbound>(`/api/v1/admin/inbounds/${editing.id}`, {
        port: Number(editForm.port),
        name: editForm.name.trim(),
        group: editForm.group.trim(),
        settings: JSON.parse(editForm.settings),
        stream_settings: JSON.parse(editForm.stream),
        billing_multiplier: Number(editForm.billingMultiplier),
      })
      setEditing(null)
      setNotice(`入站已更新：config_version=${updated.config_version}，正在自动下发到 Xray，状态会自动刷新。`)
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setEditErr(errText(err))
    } finally {
      setSaving(false)
    }
  }

  async function submitSimpleEdit(e: React.FormEvent) {
    e.preventDefault()
    if (!editing) return
    const port = Number(editSimpleForm.port)
    if (!Number.isInteger(port) || port < 1 || port > 65535) return setEditErr('端口必须是 1–65535 的整数')
    const mult = Number(editSimpleForm.billingMultiplier)
    if (Number.isNaN(mult) || mult < 0.1 || mult > 100) return setEditErr('节点倍率必须是 0.1–100 的数字')
    if (simpleIsReality(editSimpleForm)) {
      const host = simpleDestHost(editSimpleForm)
      if (!host) return setEditErr('REALITY 域名必填')
      if (!editSimpleForm.privateKey || !editSimpleForm.publicKey || !editSimpleForm.shortId) {
        return setEditErr('密钥缺失：请点「重新生成密钥」')
      }
    }
    setSaving(true)
    setEditErr('')
    try {
      const updated = await api.patch<Inbound>(`/api/v1/admin/inbounds/${editing.id}`, {
        port,
        name: editSimpleForm.name.trim(),
        group: editSimpleForm.group.trim(),
        settings: JSON.parse(buildSimpleSettings(editSimpleForm)),
        stream_settings: JSON.parse(buildSimpleStream(editSimpleForm)),
        billing_multiplier: Number(editSimpleForm.billingMultiplier),
      })
      setEditing(null)
      setNotice(`入站已更新：config_version=${updated.config_version}，正在自动下发到 Xray，状态会自动刷新。`)
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setEditErr(errText(err))
    } finally {
      setSaving(false)
    }
  }

  // Drag-to-reorder (ADR-023): persist the new order, then render
  // the server's answer — the source of truth, not the optimistic
  // local order. A failed persist reloads the list, so the rows can
  // never show an order the server did not store.
  async function reorderInbounds(newOrder: Inbound[]) {
    if (serverId === null || reordering) return
    setReordering(true)
    setDragId(null)
    setDropIndex(null)
    try {
      const res = await api.post<{ inbounds: Inbound[] }>('/api/v1/admin/inbounds/reorder', {
        server_id: serverId,
        ids: newOrder.map((ib) => ib.id),
      })
      setInbounds(res.inbounds)
      setNotice('顺序已保存：列表、订阅和下发配置都按新顺序。')
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
      await load()
    } finally {
      setReordering(false)
    }
  }

  async function disableInbound(ib: Inbound) {
    if (!window.confirm(`停用入站 :${ib.port}？停用后它不再出现在订阅里，其节点同步禁用（软删除，可再启用）。`)) return
    try {
      await api.del(`/api/v1/admin/inbounds/${ib.id}`)
      setNotice('入站已停用。')
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  async function enableInbound(ib: Inbound) {
    try {
      await api.patch(`/api/v1/admin/inbounds/${ib.id}`, { enabled: true })
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  // Tunnel destination for display: the settings JSON is
  // {address, port, udp?} — a parse failure shows as "—" instead
  // of breaking the row (the row was valid when written).
  function tunnelDest(ib: Inbound): { address: string; port: number; udp: boolean } | null {
    try {
      const s = JSON.parse(ib.settings) as { address?: unknown; port?: unknown; udp?: unknown }
      if (typeof s.address !== 'string' || typeof s.port !== 'number') return null
      return { address: s.address, port: s.port, udp: s.udp === true }
    } catch {
      return null
    }
  }

  async function submitTunnelCreate(e: React.FormEvent) {
    e.preventDefault()
    if (serverId === null) return
    const port = Number(tunnelPort)
    const destPort = Number(tunnelDestPort)
    const address = tunnelAddress.trim()
    if (!port || port < 1 || port > 65535) return setTunnelErr('监听端口须为 1-65535')
    if (!address) return setTunnelErr('目标地址必填（域名或 IP）')
    if (!destPort || destPort < 1 || destPort > 65535) return setTunnelErr('目标端口须为 1-65535')
    setTunnelSaving(true)
    setTunnelErr('')
    try {
      await api.post('/api/v1/admin/inbounds', {
        server_id: serverId,
        protocol: 'tunnel',
        port,
        settings: { address, port: destPort, udp: tunnelUDP },
        stream_settings: {},
      })
      setNotice(`Tunnel 已创建：:${port} → ${address}:${destPort}${tunnelUDP ? '（TCP+UDP）' : '（TCP）'}，正在自动下发。`)
      setShowTunnelCreate(false)
      setTunnelPort('')
      setTunnelAddress('')
      setTunnelDestPort('')
      setTunnelUDP(false)
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setTunnelErr(errText(err))
    } finally {
      setTunnelSaving(false)
    }
  }

  async function deleteTunnel(ib: Inbound) {
    const dest = tunnelDest(ib)
    if (
      !window.confirm(
        `删除 Tunnel :${ib.port}${dest ? ` → ${dest.address}:${dest.port}` : ''}？删除后该端口停止转发，其他入站不受影响（可再新建）。`,
      )
    )
      return
    try {
      await api.del(`/api/v1/admin/inbounds/${ib.id}`)
      setNotice('Tunnel 已删除，其他入站不受影响。')
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  async function toggleNode(n: Node) {
    try {
      await api.post(`/api/v1/admin/nodes/${n.id}/toggle`, {})
      setNotice(n.enabled ? '节点已关闭，订阅里将不再出现它。' : '节点已开启。')
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  async function copyNodeLink(ib: Inbound) {
    try {
      const res = await api.get<InboundLink>(`/api/v1/admin/inbounds/${ib.id}/link`)
      const ok = await copyText(res.link)
      setCopiedId(ib.id)
      setNotice(ok ? '节点链接已复制到剪贴板。' : '复制失败，请检查浏览器剪贴板权限。')
      window.setTimeout(() => setCopiedId((cur) => (cur === ib.id ? null : cur)), 2000)
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      if (e instanceof ApiError && e.status === 404) {
        setNotice('这个入站还没有开通的用户，暂时没有节点链接。先去用户页开通，再回来复制。')
        return
      }
      setErr(errText(e))
    }
  }

  async function pingInbound(ib: Inbound) {
    try {
      const res = await api.post<InboundPing>(`/api/v1/admin/inbounds/${ib.id}/ping`, {})
      setPings((cur) => ({ ...cur, [ib.id]: res }))
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  // Clone: same protocol / settings / stream_settings, node name +
  // "-副本", a free port from the port-check suggestion. Clients are
  // NOT copied — the clone starts empty, grant users to it afterwards.
  async function cloneInbound(ib: Inbound) {
    try {
      const res = await api.post<{ inbound: Inbound }>(`/api/v1/admin/inbounds/${ib.id}/clone`, {})
      setNotice(`已克隆为新入站 :${res.inbound.port}（客户端未复制，需重新开通用户），正在自动下发。`)
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  // Cross-server clone / move (ADR-017). The target port is suggested
  // on the target server (preferring the source port); the REALITY
  // keypair + shortId (and the SS2022 server key) are regenerated on
  // the target — a private key is never copied to another server.
  // Clone: clients stay behind (grant users to the new node
  // afterwards). Move: clients follow the inbound to the target —
  // their subscriptions render the new node automatically — and the
  // source inbound is disabled.
  async function submitCrossOp() {
    if (!crossOp || crossTarget === null) return
    const { ib, kind } = crossOp
    if (kind === 'move' && !window.confirm(
      `把入站 :${ib.port} 移动到另一台服务器？${ib.client_count ?? 0} 个客户端会跟随到新入站（订阅自动更新），源入站随即停用。`,
    )) return
    setCrossBusy(true)
    setErr('')
    try {
      const res = await api.post<{ inbound: Inbound; clients_moved?: number }>(
        `/api/v1/admin/inbounds/${ib.id}/${kind}`,
        { target_server_id: crossTarget },
      )
      if (kind === 'clone') {
        setNotice(`已跨节点克隆到 :${res.inbound.port}（REALITY 密钥对已在目标服务器重新生成，客户端未复制，需重新开通用户），正在自动下发。`)
      } else {
        setNotice(`已移动到 :${res.inbound.port}，${res.clients_moved ?? 0} 个客户端已跟随（订阅自动更新），源入站已停用。`)
      }
      setCrossOp(null)
      setCrossTarget(null)
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setCrossBusy(false)
    }
  }

  const formFields = (f: InboundForm, setF: (v: InboundForm) => void) => (
    <>
      <label className="field">
        <span>协议 *</span>
        <select value={f.protocol} onChange={(e) => setF({ ...f, protocol: e.target.value })}>
          <option value="vless">vless（VLESS + REALITY）</option>
          <option value="trojan">trojan（Trojan + REALITY / TLS）</option>
          <option value="vmess">vmess（VMess TCP / WS）</option>
          <option value="hysteria2">hysteria2（Hysteria2 + TLS）</option>
          <option value="shadowsocks">shadowsocks</option>
        </select>
        <small>
          {f.protocol === 'shadowsocks'
            ? 'Shadowsocks：settings 里写 method（+ SS2022 的 password 服务端密钥），stream_settings 只要 {"network":"tcp"}。'
            : f.protocol === 'vmess'
              ? 'VMess：settings 里的 security 是加密方式（默认 aes-128-gcm），stream_settings 的 network 是 tcp 或 ws（ws 时加 wsSettings.path / headers.Host）。'
              : f.protocol === 'hysteria2'
                ? 'Hysteria2：stream_settings 必须是 {"network":"hysteria","security":"tls","tlsSettings":{"serverName":"","alpn":["h3"]}}，证书用面板域名的 ACME 证书（须开启 ACME）。'
                : f.protocol === 'trojan'
                  ? 'Trojan：REALITY（stream_settings.security="reality"）或 TLS（security="tls"，tlsSettings.serverName 留空即面板域名，须开启 ACME）。'
                  : 'VLESS：stream_settings 必须是 REALITY。'}
        </small>
      </label>
      <label className="field">
        <span>端口 *</span>
        <input type="number" min={1} max={65535} value={f.port} onChange={(e) => setF({ ...f, port: e.target.value })} required />
      </label>
      <label className="field">
        <span>节点展示名</span>
        <input
          value={f.name}
          onChange={(e) => setF({ ...f, name: e.target.value })}
          placeholder="留空则自动生成，如 启明-443"
        />
      </label>
      <label className="field">
        <span>分组</span>
        <input
          value={f.group}
          onChange={(e) => setF({ ...f, group: e.target.value })}
          placeholder="留空为未分组，如 香港 / 美国 / 家宽"
          maxLength={64}
        />
        <small>自由填写的分组标签；改分组不触发下发。</small>
      </label>
      <label className="field">
        <span>节点倍率（0.1–100）</span>
        <input
          type="number"
          min={0.1}
          max={100}
          step="any"
          value={f.billingMultiplier}
          onChange={(e) => setF({ ...f, billingMultiplier: e.target.value })}
        />
        <small>计费流量 =（上行 + 下行）× 套餐方向倍率 × 此倍率。改倍率只影响之后产生的流量，不重算历史，也不触发下发。</small>
      </label>
      <label className="field">
        <span>settings（JSON）*</span>
        <textarea rows={4} value={f.settings} onChange={(e) => setF({ ...f, settings: e.target.value })} spellCheck={false} />
      </label>
      <label className="field">
        <span>stream_settings（JSON）*</span>
        <textarea rows={12} value={f.stream} onChange={(e) => setF({ ...f, stream: e.target.value })} spellCheck={false} />
        <small>REALITY 密钥对必须用 `xray x25519` 生成，不能用随机数冒充；TLS 入站（Trojan + TLS / Hysteria2）的证书由服务器自动分发，stream 里只写 serverName，不写证书路径。</small>
      </label>
    </>
  )

  if (loading) return <Loading />

  // Group filter (ADR-015): the distinct labels come from the loaded
  // rows, so the chips never disappear while filtering.
  // Tunnels (ADR-024) are not serving inbounds: they have no node,
  // no clients and no subscription, so they live in their own
  // section below and never in this table.
  const servingInbounds = inbounds.filter((ib) => ib.protocol !== 'tunnel')
  const tunnels = inbounds.filter((ib) => ib.protocol === 'tunnel')
  const visibleInbounds = groupFilter === 'all' ? servingInbounds : servingInbounds.filter((ib) => (ib.group ?? '') === groupFilter)
  // 客户端过滤 + 排序后的入站（只影响展示；下发 / 克隆 / 拖动逻辑
  // 读的仍是原始顺序）。搜索匹配节点名、端口、协议与分组。
  const lq = listSearch.trim().toLowerCase()
  const displayedInbounds = visibleInbounds
    .filter((ib) => {
      if (syncFilter === 'stopped' && !isEmptyStopped(ib)) return false
      if (syncFilter !== 'all' && syncFilter !== 'stopped' && ib.sync_status !== syncFilter) return false
      if (!lq) return true
      const nodeName = nodes[ib.id]?.[0]?.name ?? ''
      return (
        nodeName.toLowerCase().includes(lq) ||
        String(ib.port).includes(lq) ||
        ib.protocol.toLowerCase().includes(lq) ||
        (ib.group ?? '').toLowerCase().includes(lq)
      )
    })
    .sort((a, b) => {
      if (!sortKey) return 0
      const dir = sortDir === 'asc' ? 1 : -1
      if (sortKey === 'port') return (a.port - b.port) * dir
      return ((a.traffic_total_bytes ?? 0) - (b.traffic_total_bytes ?? 0)) * dir
    })
  // 拖动排序只在“全部分组、无搜索、无同步筛选、无排序”时可用：
  // 拖的是完整列表，子集顺序写回去会打乱其余入站（与分组筛选
  // 暂停拖动的道理相同，ADR-023）。
  const canDrag = groupFilter === 'all' && lq === '' && syncFilter === 'all' && sortKey === null && !reordering

  // 可排序表头：点一下升序、再点降序、第三下取消排序。
  function toggleSort(key: 'port' | 'traffic', defaultDir: 'asc' | 'desc') {
    if (sortKey !== key) {
      setSortKey(key)
      setSortDir(defaultDir)
    } else if (sortDir === 'asc') {
      setSortDir('desc')
    } else {
      setSortKey(null)
    }
  }
  function sortTh(label: string, key: 'port' | 'traffic', defaultDir: 'asc' | 'desc') {
    const active = sortKey === key
    const cls = active ? (sortDir === 'asc' ? 'th-sort asc' : 'th-sort desc') : 'th-sort'
    return (
      <th style={{ whiteSpace: 'nowrap' }}>
        <button type="button" className={cls} onClick={() => toggleSort(key, defaultDir)} title="点击排序">
          {label}
        </button>
      </th>
    )
  }

  return (
    <section>
      <div className="page-head">
        <h2>入站管理</h2>
        <button className="btn" onClick={openCreate}>
          {showCreate ? '收起创建表单' : '新建入站'}
        </button>
      </div>
      <label className="field">
        <span>服务器</span>
        <select value={serverId ?? ''} onChange={(e) => setServerId(Number(e.target.value))}>
          {servers.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name}（{s.address}）{s.is_local ? ' · 本机' : s.status === 'online' ? ' · 在线' : ' · 离线'}
            </option>
          ))}
        </select>
        {serverId !== null && !servers.find((s) => s.id === serverId)?.is_local && (
          <small>远端服务器：下发走 Agent（WebSocket 为主、HTTP 拉取兜底），Agent 离线时入站停留在 pending。</small>
        )}
      </label>
      <label className="field">
        <span>分组筛选</span>
        <select value={groupFilter} onChange={(e) => setGroupFilter(e.target.value)}>
          <option value="all">全部分组</option>
          <option value="">未分组</option>
          {[...new Set(inbounds.map((ib) => ib.group).filter((g) => g !== ''))].sort().map((g) => (
            <option key={g} value={g}>
              {g}
            </option>
          ))}
        </select>
      </label>
      <ErrorBox msg={err} onClose={() => setErr('')} />
      {notice && (
        <div className="ok">
          {notice} <button className="btn btn-ghost btn-sm" onClick={() => setNotice('')}>关闭</button>
        </div>
      )}
      <p className="muted">
        入站是节点的唯一事实来源：建入站时自动同步创建同名节点，没有单独创建节点的入口。
        新建 / 修改 / 开通用户后自动下发到 Xray（1 秒内防抖合并），无需手动跑命令；
        下发失败时状态显示「下发失败」并给出原因，可点「重试下发」手动再试一次。
        入站没有有效用户时下发空配置，状态显示「无有效用户，已停服」——这是正常停服，
        不是失败；重新开通用户后自动恢复服务。
        {canDrag
          ? '拖动每行左侧的 ⋮⋮ 可以调整顺序，松开即保存；顺序同时决定订阅里节点的排列和下发配置里入站的顺序。'
          : '筛选或排序激活时不可拖动排序：清空搜索、切回「全部分组」并取消排序后再拖。'}
      </p>

      {crossOp && (
        <form
          className="card"
          onSubmit={(e) => {
            e.preventDefault()
            void submitCrossOp()
          }}
        >
          <h3>
            {crossOp.kind === 'clone' ? '跨节点克隆' : '移动入站'} :{crossOp.ib.port}
            （{crossOp.ib.protocol}）
          </h3>
          <label className="field">
            <span>目标服务器 *</span>
            <select
              value={crossTarget ?? ''}
              onChange={(e) => setCrossTarget(Number(e.target.value))}
              required
            >
              {servers
                .filter((s) => s.id !== crossOp.ib.server_id)
                .map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}（{s.address}）{s.is_local ? ' · 本机' : s.status === 'online' ? ' · 在线' : ' · 离线'}
                  </option>
                ))}
            </select>
            <small>
              端口自动取目标服务器上的空闲端口（优先用源端口）。
              {crossOp.kind === 'clone'
                ? 'REALITY 密钥对与 SS2022 服务端密钥在目标服务器重新生成（私钥不跨服务器复制），客户端不复制，需重新开通用户。'
                : '客户端会跟随到新入站（凭据不变，订阅自动更新），源入站随即停用；中转链不跟随，需在目标服务器上重建。'}
            </small>
          </label>
          <div className="row">
            <button className="btn" type="submit" disabled={crossBusy || crossTarget === null}>
              {crossBusy ? '提交中…' : crossOp.kind === 'clone' ? '确认克隆' : '确认移动'}
            </button>
            <button
              className="btn btn-ghost"
              type="button"
              onClick={() => {
                setCrossOp(null)
                setCrossTarget(null)
              }}
            >
              取消
            </button>
          </div>
        </form>
      )}

      {showCreate && (
        <form className="card" onSubmit={mode === 'simple' ? submitSimpleCreate : submitCreate}>
          <h3>新建入站</h3>
          <div className="row">
            <button type="button" className={mode === 'simple' ? 'btn btn-sm' : 'btn btn-ghost btn-sm'} onClick={() => switchMode('simple')}>
              简易模式
            </button>
            <button type="button" className={mode === 'expert' ? 'btn btn-sm' : 'btn btn-ghost btn-sm'} onClick={() => switchMode('expert')}>
              专家模式
            </button>
            <small>{mode === 'simple' ? '只填几项就能建入站，密钥由服务器自动生成。' : '手写 settings / stream_settings JSON，适合调试。'}</small>
          </div>
          <label className="field">
            <span>服务器 *</span>
            <select value={formServerId ?? ''} onChange={(e) => setFormServerId(Number(e.target.value))} required>
              {servers.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}（{s.address}）{s.is_local ? ' · 本机' : s.status === 'online' ? ' · 在线' : ' · 离线'}
                </option>
              ))}
            </select>
            <small>入站归属于这台服务器；本机由 Master 直接下发，远端由该服务器的 Agent 下发。</small>
          </label>
          {mode === 'simple' ? (
            <SimpleInboundFields
              form={simpleForm}
              setForm={setSimpleForm}
              keysLoading={keysLoading}
              onRegenKeys={() => void genKeys('create')}
              showPrivate={showPrivate}
              setShowPrivate={setShowPrivate}
              portCheck={portCheck}
              onPortBlur={() => void checkPort(simpleForm.port, formServerId)}
              onUseSuggestedPort={() => {
                if (portCheck && portCheck.suggested_port > 0) {
                  setSimpleForm((f) => ({ ...f, port: String(portCheck.suggested_port) }))
                  setPortCheck(null)
                }
              }}
              randomPort={randomPort}
              onPortEdit={() => setRandomPort(null)}
              probeResults={probeResults}
              probing={probing}
              onProbeDest={() => void probeHosts([simpleDestHost(simpleForm)], 'create')}
              onProbeBest={() => void probeBest('create')}
            />
          ) : (
            formFields(form, setForm)
          )}
          <ErrorBox msg={formErr} />
          <button className="btn" type="submit" disabled={saving}>
            {saving ? '提交中…' : '创建入站'}
          </button>
        </form>
      )}

      {editing && (
        <form className="card" onSubmit={editMode === 'simple' ? submitSimpleEdit : submitEdit}>
          <h3>编辑入站 :{editing.port}</h3>
          {editMode === 'simple' ? (
            <>
              <p className="muted">简易模式编辑：改端口、域名或指纹后保存即自动下发；密钥只在你点「重新生成密钥」后才换，平时不动。</p>
              <SimpleInboundFields
                form={editSimpleForm}
                setForm={setEditSimpleForm}
                keysLoading={keysLoading}
                onRegenKeys={() => void genKeys('edit')}
                showPrivate={showPrivate}
                setShowPrivate={setShowPrivate}
                portCheck={portCheck}
                onPortBlur={() => void checkPort(editSimpleForm.port, editing.server_id)}
                onUseSuggestedPort={() => {
                  if (portCheck && portCheck.suggested_port > 0) {
                    setEditSimpleForm((f) => ({ ...f, port: String(portCheck.suggested_port) }))
                    setPortCheck(null)
                  }
                }}
                probeResults={probeResults}
                probing={probing}
                onProbeDest={() => void probeHosts([simpleDestHost(editSimpleForm)], 'edit')}
                onProbeBest={() => void probeBest('edit')}
              />
            </>
          ) : (
            <>
              <p className="muted">这个入站不是简易模板建的，只能用专家模式编辑，以免改坏手调的 JSON。</p>
              {formFields(editForm, setEditForm)}
            </>
          )}
          <ErrorBox msg={editErr} />
          <div className="row">
            <button className="btn" type="submit" disabled={saving}>
              {saving ? '保存中…' : '保存修改'}
            </button>
            <button className="btn btn-ghost" type="button" onClick={() => setEditing(null)}>
              取消
            </button>
          </div>
          <p className="muted">保存后 config_version +1，自动下发到 Xray。</p>
        </form>
      )}

      {servingInbounds.length === 0 ? (
        <div className="empty">这台服务器上还没有入站。点右上角「新建入站」，先建一个入站（VLESS / Trojan + REALITY，或 Shadowsocks）。</div>
      ) : (
        <>
          <div className="toolbar">
            <input
              className="toolbar-search"
              type="search"
              value={listSearch}
              onChange={(e) => setListSearch(e.target.value)}
              placeholder="搜索节点名、端口、协议或分组…"
              aria-label="搜索入站"
            />
            <div className="row" role="group" aria-label="同步状态筛选">
              {(
                [
                  ['all', '全部'],
                  ['synced', '已同步'],
                  ['pending', '待下发'],
                  ['syncing', '下发中'],
                  ['failed', '下发失败'],
                  ['stopped', '已停服'],
                ] as const
              ).map(([v, label]) => (
                <button
                  key={v}
                  type="button"
                  className={syncFilter === v ? 'chip active' : 'chip'}
                  onClick={() => setSyncFilter(v)}
                >
                  {label}
                </button>
              ))}
            </div>
            <span className="muted">
              共 {visibleInbounds.length} 个入站，筛选出 {displayedInbounds.length} 个
            </span>
          </div>
          {displayedInbounds.length === 0 ? (
            <div className="empty">没有匹配的入站，换个关键词或筛选条件试试。</div>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th title="拖动调整顺序">⋮⋮</th>
                    {sortTh('节点 / 端口', 'port', 'asc')}
                    <th>协议</th>
                    <th>节点倍率</th>
                    <th>分组</th>
                    <th>客户端</th>
                    {sortTh('流量（今日 / 累计）', 'traffic', 'desc')}
                    <th>版本</th>
                    <th>同步状态</th>
                    <th>入站</th>
                    <th>节点</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {displayedInbounds.map((ib, index) => {
              const ns = nodes[ib.id] ?? []
              const n = ns[0]
              const ping = pings[ib.id]
              // HTML5 drag-and-drop, no library (ADR-023): the grip
              // cell is the handle — dragging a row by its buttons
              // would fight with clicking them. Dragging is off
              // while any filter or sort is on (a filtered/sorted
              // list is a subset or a different order; persisting
              // it would corrupt the rest) and while a reorder is
              // in flight — see canDrag above.
              const draggable = canDrag
              return (
                <tr
                  key={ib.id}
                  draggable={draggable}
                  onDragStart={(e) => {
                    if (!draggable) return
                    e.dataTransfer.effectAllowed = 'move'
                    e.dataTransfer.setData('text/plain', String(ib.id))
                    setDragId(ib.id)
                  }}
                  onDragOver={(e) => {
                    if (dragId === null || dragId === ib.id) return
                    e.preventDefault()
                    e.dataTransfer.dropEffect = 'move'
                    if (dropIndex !== index) setDropIndex(index)
                  }}
                  onDragLeave={() => {
                    if (dropIndex === index) setDropIndex(null)
                  }}
                  onDrop={(e) => {
                    e.preventDefault()
                    if (dragId === null || dragId === ib.id) return
                    const next = displayedInbounds.filter((x) => x.id !== dragId)
                    // Dropping on a row takes that row's place
                    // (the row shifts by one); dropping past the
                    // last row (dropIndex null after dragLeave)
                    // appends at the end.
                    const at = dropIndex === null ? next.length : Math.min(dropIndex, next.length)
                    const dragged = displayedInbounds.find((x) => x.id === dragId)
                    if (!dragged) return
                    next.splice(at, 0, dragged)
                    // Tunnels (ADR-024) are not draggable, but the
                    // reorder endpoint wants the server's full
                    // inbound list: merge them back in their old
                    // positions, so a serving-inbound drag never
                    // moves a tunnel.
                    let i = 0
                    const merged = inbounds.map((x) => (x.protocol === 'tunnel' ? x : next[i++]))
                    void reorderInbounds(merged)
                  }}
                  onDragEnd={() => {
                    setDragId(null)
                    setDropIndex(null)
                  }}
                  style={
                    dragId === ib.id
                      ? { opacity: 0.5 }
                      : dropIndex === index && dragId !== null
                        ? { outline: '2px solid var(--hatch-widget-accent, #2563eb)', outlineOffset: -2 }
                        : undefined
                  }
                >
                  <td title={draggable ? '拖动调整顺序' : '筛选或排序激活时不可拖动排序'} style={{ cursor: draggable ? 'grab' : undefined, userSelect: 'none' }}>
                    ⋮⋮
                  </td>
                  <td>
                    <strong>{n?.name ?? `启明-${ib.port}`}</strong>
                    <br />
                    <span className="muted">:{ib.port}</span>
                  </td>
                  <td>{ib.protocol}</td>
                  <td>×{ib.billing_multiplier ?? 1}</td>
                  <td>{ib.group ? ib.group : <span className="muted">未分组</span>}</td>
                  <td>{ib.client_count ?? '—'}</td>
                  <td>
                    {/* Traffic (ADR-012): today, and the total over
                        the retention window (90 days by default).
                        The total is the inbound's whole traffic —
                        attributed users plus unattributed bytes. */}
                    {fmtBytes(ib.traffic_today_bytes ?? 0)}
                    <br />
                    <span className="muted">累计 {fmtBytes(ib.traffic_total_bytes ?? 0)}</span>
                  </td>
                  <td>v{ib.config_version}</td>
                  <td>
                    {syncBadge(ib.sync_status, ib.sync_detail)}
                    {ib.sync_status === 'failed' && ib.sync_detail && (
                      <div className="muted">
                        <small>{ib.sync_detail}</small>
                      </div>
                    )}
                    {isEmptyStopped(ib) && (
                      <div className="muted">
                        <small>无有效用户，Xray 已停止服务该入站；重新开通用户后自动恢复，无需手动下发。</small>
                      </div>
                    )}
                    {ping && (
                      <div className="muted">
                        <small>{ping.ok ? `延迟约 ${ping.latency_ms}ms` : `未监听：${ping.error ?? '端口无响应'}`}</small>
                      </div>
                    )}
                  </td>
                  <td>
                    {ib.enabled ? (
                      <span className="badge badge-ok">启用</span>
                    ) : (
                      <span className="badge badge-bad">停用</span>
                    )}
                  </td>
                  <td>
                    {n ? (
                      <>
                        {n.enabled ? (
                          <span className="badge badge-ok">启用</span>
                        ) : (
                          <span className="badge badge-neutral">关闭</span>
                        )}{' '}
                        <button className="btn btn-ghost btn-sm" onClick={() => toggleNode(n)}>
                          {n.enabled ? '关闭节点' : '开启节点'}
                        </button>
                      </>
                    ) : (
                      '—'
                    )}
                  </td>
                  <td className="row">
                    <button
                      className="btn btn-sm"
                      onClick={() => applyInbound(ib)}
                      disabled={applyingId === ib.id || ib.sync_status === 'syncing'}
                    >
                      {applyingId === ib.id || ib.sync_status === 'syncing'
                        ? '下发中…'
                        : ib.sync_status === 'failed'
                          ? '重试下发'
                          : '立即下发'}
                    </button>
                    <button className="btn btn-ghost btn-sm" onClick={() => startEdit(ib)}>
                      编辑
                    </button>
                    <button className="btn btn-ghost btn-sm" onClick={() => void copyNodeLink(ib)}>
                      {copiedId === ib.id ? '已复制' : '复制链接'}
                    </button>
                    <button className="btn btn-ghost btn-sm" onClick={() => void pingInbound(ib)}>
                      测延迟
                    </button>
                    <button className="btn btn-ghost btn-sm" onClick={() => void cloneInbound(ib)}>
                      克隆
                    </button>
                    {servers.filter((s) => s.id !== ib.server_id).length > 0 && (
                      <>
                        <button
                          className="btn btn-ghost btn-sm"
                          onClick={() => {
                            setCrossOp({ ib, kind: 'clone' })
                            setCrossTarget(servers.find((s) => s.id !== ib.server_id)?.id ?? null)
                          }}
                        >
                          跨节点克隆
                        </button>
                        {ib.enabled && (
                          <button
                            className="btn btn-ghost btn-sm"
                            onClick={() => {
                              setCrossOp({ ib, kind: 'move' })
                              setCrossTarget(servers.find((s) => s.id !== ib.server_id)?.id ?? null)
                            }}
                          >
                            移动
                          </button>
                        )}
                      </>
                    )}
                    {ib.enabled ? (
                      <button className="btn btn-danger btn-sm" onClick={() => disableInbound(ib)}>
                        停用
                      </button>
                    ) : (
                      <button className="btn btn-sm" onClick={() => enableInbound(ib)}>
                        启用
                      </button>
                    )}
                  </td>
                </tr>
              )
            })}
          </tbody>
              </table>
            </div>
          )}
        </>
      )}

      <h3>Tunnel（端口转发）</h3>
      <p className="muted">
        <small>
          Tunnel 把本服务器某个端口的流量原样转发到固定目标（Xray dokodemo-door），无认证、无客户端、不进节点列表、不产生订阅。
          目标改了要删除重建；删除 Tunnel 只停掉自己的监听，不影响其他入站。
        </small>
      </p>
      <div className="row">
        <button
          className="btn"
          onClick={() => {
            setShowTunnelCreate((v) => !v)
            setTunnelErr('')
          }}
        >
          {showTunnelCreate ? '收起' : '新建 Tunnel'}
        </button>
      </div>
      {showTunnelCreate && (
        <form className="card" onSubmit={submitTunnelCreate}>
          <h3>新建 Tunnel</h3>
          <div className="form-grid">
            <label className="field">
              <span>监听端口 *</span>
              <input
                type="number"
                min={1}
                max={65535}
                value={tunnelPort}
                onChange={(e) => setTunnelPort(e.target.value)}
                required
                placeholder="如 24480"
              />
            </label>
            <label className="field">
              <span>目标地址 *</span>
              <input
                value={tunnelAddress}
                onChange={(e) => setTunnelAddress(e.target.value)}
                required
                placeholder="域名或 IP，如 203.0.113.10"
              />
            </label>
            <label className="field">
              <span>目标端口 *</span>
              <input
                type="number"
                min={1}
                max={65535}
                value={tunnelDestPort}
                onChange={(e) => setTunnelDestPort(e.target.value)}
                required
                placeholder="如 8080"
              />
            </label>
            <label className="field">
              <span>同时转发 UDP</span>
              <span className="row">
                <label className="field-check">
                  <span>
                    <input type="checkbox" checked={tunnelUDP} onChange={(e) => setTunnelUDP(e.target.checked)} /> UDP（默认只转发 TCP）
                  </span>
                </label>
              </span>
            </label>
          </div>
          <ErrorBox msg={tunnelErr} />
          <button className="btn" type="submit" disabled={tunnelSaving}>
            {tunnelSaving ? '提交中…' : '创建 Tunnel'}
          </button>
        </form>
      )}
      {tunnels.length === 0 ? (
        <div className="empty">这台服务器还没有 Tunnel。点上方「新建 Tunnel」添加一个端口转发。</div>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>监听端口</th>
                <th>目标</th>
                <th>UDP</th>
                <th>版本</th>
                <th>同步状态</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {tunnels.map((ib) => {
                const dest = tunnelDest(ib)
                return (
                  <tr key={ib.id}>
                    <td>
                      <strong>:{ib.port}</strong>
                      {!ib.enabled && <span className="badge badge-bad">已停用</span>}
                    </td>
                    <td>{dest ? `${dest.address}:${dest.port}` : <span className="muted">—</span>}</td>
                    <td>
                      {dest?.udp ? (
                        <span className="badge badge-info">是</span>
                      ) : (
                        <span className="badge badge-neutral">否</span>
                      )}
                    </td>
                    <td>v{ib.config_version}</td>
                    <td>{syncBadge(ib.sync_status, ib.sync_detail)}</td>
                    <td className="row">
                      <button
                        className="btn btn-sm"
                        onClick={() => applyInbound(ib)}
                        disabled={applyingId === ib.id || ib.sync_status === 'syncing'}
                      >
                        {applyingId === ib.id || ib.sync_status === 'syncing'
                          ? '下发中…'
                          : ib.sync_status === 'failed'
                            ? '重试下发'
                            : '立即下发'}
                      </button>
                      {ib.enabled ? (
                        <button className="btn btn-danger btn-sm" onClick={() => void deleteTunnel(ib)}>
                          删除
                        </button>
                      ) : (
                        <button className="btn btn-sm" onClick={() => void enableInbound(ib)}>
                          启用
                        </button>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
