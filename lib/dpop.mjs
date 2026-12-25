// DPoP（RFC 9449）最小实现：P-256 密钥、ES256 proof、jkt 指纹、ath 哈希
// 仅依赖 WebCrypto（Bun / Node 18+ 均内置）

const enc = new TextEncoder()

export function b64url(input) {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : Buffer.from(input)
  return buf.toString('base64url')
}

export async function sha256(data) {
  const bytes = typeof data === 'string' ? enc.encode(data) : data
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
}

/** 生成 P-256 密钥对，返回可持久化的字段（dpop_d 为私钥标量） */
export async function generateDpopKey() {
  const kp = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  )
  const jwk = await crypto.subtle.exportKey('jwk', kp.privateKey)
  const pub = { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }
  return {
    dpop_d: jwk.d,
    dpop_x: jwk.x,
    dpop_y: jwk.y,
    dpop_jkt: await jwkThumbprint(pub),
  }
}

/** RFC 7638 JWK thumbprint：SHA-256(JSON{crv,kty,x,y}) base64url */
export async function jwkThumbprint(pub) {
  const canonical = JSON.stringify({ crv: pub.crv, kty: pub.kty, x: pub.x, y: pub.y })
  return b64url(await sha256(canonical))
}

/** 从保存的 auth 字段还原私钥 JWK */
export function privateJwkFromAuth(auth) {
  if (!auth?.dpop_d || !auth?.dpop_x || !auth?.dpop_y) {
    throw new Error('缺少 DPoP 密钥（dpop_d），请重新登录简蛋')
  }
  return { kty: 'EC', crv: 'P-256', x: auth.dpop_x, y: auth.dpop_y, d: auth.dpop_d, ext: true }
}

export function publicJwkFromAuth(auth) {
  return { kty: 'EC', crv: 'P-256', x: auth.dpop_x, y: auth.dpop_y }
}

/** 去掉 URL 的查询串与片段（htu 要求） */
export function htuOf(url) {
  const u = new URL(url)
  u.search = ''
  u.hash = ''
  return u.toString()
}

/** 访问令牌哈希 ath = base64url(SHA-256(access_token)) */
export async function athOf(accessToken) {
  return b64url(await sha256(accessToken))
}

/**
 * 生成 DPoP proof JWT。
 * @param {object} auth 保存的登录信息（含 dpop_d/x/y）
 * @param {{htm:string, htu:string, nonce?:string, ath?:string}} opts
 */
export async function createDpopProof(auth, { htm, htu, nonce, ath }) {
  const jwk = privateJwkFromAuth(auth)
  const key = await crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  )
  const header = {
    typ: 'dpop+jwt',
    alg: 'ES256',
    jwk: publicJwkFromAuth(auth),
  }
  const payload = {
    jti: crypto.randomUUID(),
    htm: String(htm || 'POST').toUpperCase(),
    htu: htuOf(htu),
    iat: Math.floor(Date.now() / 1000),
  }
  if (ath) payload.ath = ath
  if (nonce) payload.nonce = nonce

  const signingInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(payload))}`
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    enc.encode(signingInput),
  )
  return `${signingInput}.${b64url(new Uint8Array(sig))}`
}
