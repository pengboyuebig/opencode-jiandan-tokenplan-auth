import { describe, expect, test } from 'bun:test'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import pluginModule, { _internal } from '../index.mjs'
import { parseDesktopVersionText } from '../lib/const.mjs'
import { createDpopProof, generateDpopKey, jwkThumbprint } from '../lib/dpop.mjs'
import { errorCodeFromText, errorCodeOf } from '../lib/errors.mjs'
import {
  buildUsage,
  conversationIdFromBody,
  errorInfo,
  fetchPlanModels,
  isNonceChallenge,
  toMagpieModel,
} from '../lib/plan.mjs'

async function makeAuth(extra = {}) {
  const key = await generateDpopKey()
  return {
    access: 'AT1',
    refresh: 'RT1',
    expires: Date.now() + 3600_000,
    ...key,
    ...extra,
  }
}

describe('错误码解析', () => {
  test('errorCodeOf 兼容字符串、对象、信封和 error_code 字段', () => {
    expect(errorCodeOf({ error: 'RATE_LIMITED' })).toBe('RATE_LIMITED')
    expect(errorCodeOf({ error: { code: 'ACCOUNT_TOKEN_INVALID' } })).toBe('ACCOUNT_TOKEN_INVALID')
    expect(errorCodeOf({ error: { type: 'auth' } })).toBe('auth')
    expect(errorCodeOf({ error: { message: 'no code' } })).toBe('')
    expect(errorCodeOf({ code: 401, message: 'token expired' })).toBe('401')
    expect(errorCodeOf({ error: 'E1', error_code: 'E2' })).toBe('E1')
    expect(errorCodeOf({ error: null, error_code: 'E2' })).toBe('E2')
    expect(errorCodeOf(null)).toBe('')
  })

  test('errorCodeFromText 解析字符串错误码和无效 JSON', () => {
    expect(errorCodeFromText('{"error":"ACCOUNT_TOKEN_EXPIRED"}')).toBe('ACCOUNT_TOKEN_EXPIRED')
    expect(errorCodeFromText('{"error":{"code":"ACCOUNT_TOKEN_INVALID"}}')).toBe('ACCOUNT_TOKEN_INVALID')
    expect(errorCodeFromText('not json')).toBe('')
  })
})

describe('plan 错误与 nonce 判定', () => {
  test('isNonceChallenge 处理对象型 error 无 code 的情况', () => {
    const res400 = new Response('', { status: 400, headers: { 'dpop-nonce': 'N1' } })
    expect(isNonceChallenge(res400, { error: { message: 'nonce required' } })).toBe(true)
    expect(isNonceChallenge(res400, { error: { code: 'DPOP_NONCE_REQUIRED' } })).toBe(true)
    expect(isNonceChallenge(res400, { error: { code: 'ACCOUNT_TOKEN_EXPIRED' } })).toBe(false)
    const res200 = new Response('', { status: 200, headers: { 'dpop-nonce': 'N1' } })
    expect(isNonceChallenge(res200, {})).toBe(false)
  })

  test('errorInfo 识别 HTTP 200 信封里的鉴权错误码', () => {
    const okEnvelope = new Response('{}', { status: 200 })
    expect(errorInfo(okEnvelope, { code: 401, message: 'token expired' }, '').authError).toBe(true)
    expect(errorInfo(okEnvelope, { code: 500, message: 'boom' }, '').authError).toBe(false)
    const res401 = new Response('{}', { status: 401 })
    expect(errorInfo(res401, { error: 'RATE_LIMITED' }, '').code).toBe('RATE_LIMITED')
    expect(errorInfo(res401, { error: 'RATE_LIMITED' }, '').authError).toBe(true)
  })

  test('fetchPlanModels 遇到 HTTP 200 信封鉴权错误时返回 authError，不回落公共目录', async () => {
    const calls = []
    const fetchImpl = async (url) => {
      calls.push(String(url))
      if (String(url).includes('/api/easy_egg/v1/models')) {
        return new Response(JSON.stringify({ code: 401, message: 'token expired', data: null }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        })
      }
      return new Response(JSON.stringify({ code: 0, data: [{ id: 'public', type: 'chat' }] }), {
        status: 200,
      })
    }
    const auth = await makeAuth()
    const r = await fetchPlanModels({ origin: 'http://127.0.0.1:1', auth, fetchImpl })
    expect(r.ok).toBe(false)
    expect(r.authError).toBe(true)
    expect(calls.length).toBe(1)
  })

  test('fetchPlanModels 非鉴权错误时回落公共目录', async () => {
    const fetchImpl = async (url) => {
      if (String(url).includes('/api/easy_egg/v1/models')) {
        return new Response(JSON.stringify({ code: 500, message: 'boom' }), { status: 500 })
      }
      return new Response(JSON.stringify({ code: 0, data: [{ id: 'pub', type: 'chat' }] }), {
        status: 200,
      })
    }
    const auth = await makeAuth()
    const r = await fetchPlanModels({ origin: 'http://127.0.0.1:1', auth, fetchImpl })
    expect(r.ok).toBe(true)
    expect(r.source).toBe('public')
    expect(r.models.map((m) => m.id)).toEqual(['pub'])
  })
})

describe('模型与用量转换', () => {
  test('buildUsage 计算已用额度和窗口', () => {
    const u = buildUsage({
      plan: {
        subscription: {
          planCode: 'pro',
          planName: '高级版',
          startedAt: '2026-01-01T00:00:00Z',
          expiresAt: '2026-02-01T00:00:00Z',
        },
        availableCredits: 46000,
      },
      plans: [{ planCode: 'pro', credits: 50000 }],
      profile: { displayName: 'Tester', maskedPhone: '138****0000' },
    })
    expect(u.plan).toBe('高级版')
    expect(u.user).toBe('Tester')
    expect(u.until).toBe('2026-02-01T00:00:00Z')
    expect(u.windows).toHaveLength(1)
    expect(u.windows[0].used).toBe(8)
    expect(u.windows[0].amount).toBe(4000)
    expect(u.windows[0].limit).toBe(50000)
    expect(u.windows[0].display).toContain('46,000')
    expect(u.windows[0].span).toBe(2678400)
  })

  test('toMagpieModel 转换倍率、免费、推理档位与 Anthropic API', () => {
    const free = toMagpieModel(
      {
        id: 'f',
        name: 'Free',
        multiplier: '0',
        supportsReasoning: true,
        supportsVision: false,
        reasoningSupportedEfforts: ['low', 'high'],
        protocolCapabilities: { openai: { available: false }, anthropic: { available: true } },
      },
      {},
      { baseURL: 'https://x/v1' },
    )
    expect(free.free).toBe(true)
    expect(free.rate).toBeUndefined()
    expect(free.variants).toEqual({ low: {}, high: {} })
    expect(free.api.npm).toBe('@ai-sdk/anthropic')
    expect(free.api.url).toBe('https://x/v1')

    const paid = toMagpieModel(
      { id: 'p', multiplier: '0.08', contextWindow: 1000, maxOutputTokens: 100 },
      {},
      { baseURL: 'https://x/v1' },
    )
    expect(paid.rate).toBe('x0.08')
    expect(paid.limit).toEqual({ context: 1000, output: 100 })
    expect(paid.api.npm).toBe('@ai-sdk/openai-compatible')
  })

  test('conversationIdFromBody 支持 Responses 字符串 input 与用户消息优先', () => {
    const a = conversationIdFromBody(JSON.stringify({ input: 'hello' }))
    const b = conversationIdFromBody(JSON.stringify({ input: 'hello' }))
    expect(a).toBe(b)
    expect(a).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-a[0-9a-f]{3}-[0-9a-f]{12}$/)

    const c = conversationIdFromBody(
      JSON.stringify({
        messages: [
          { role: 'system', content: 'sys' },
          { role: 'user', content: 'hi' },
        ],
      }),
    )
    const d = conversationIdFromBody(JSON.stringify({ messages: [{ role: 'user', content: 'hi' }] }))
    expect(c).toBe(d)
  })
})

describe('DPoP 与版本解析', () => {
  test('createDpopProof 生成可验证的 ES256 proof 且 htu 去掉查询串', async () => {
    const auth = await generateDpopKey()
    const proof = await createDpopProof(auth, {
      htm: 'POST',
      htu: 'https://example.com/api/x?y=1#z',
      ath: 'ATH',
      nonce: 'N',
    })
    const [h, p, s] = proof.split('.')
    const header = JSON.parse(Buffer.from(h, 'base64url').toString())
    const payload = JSON.parse(Buffer.from(p, 'base64url').toString())
    expect(header.alg).toBe('ES256')
    expect(header.jwk.d).toBeUndefined()
    expect(payload.htu).toBe('https://example.com/api/x')
    expect(payload.ath).toBe('ATH')
    expect(payload.nonce).toBe('N')
    expect(await jwkThumbprint(header.jwk)).toBe(auth.dpop_jkt)

    const pub = await crypto.subtle.importKey(
      'jwk',
      header.jwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    )
    const ok = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      pub,
      Buffer.from(s, 'base64url'),
      new TextEncoder().encode(`${h}.${p}`),
    )
    expect(ok).toBe(true)
  })

  test('parseDesktopVersionText 只解析 OpenSquilla 版本', () => {
    expect(
      parseDesktopVersionText(
        'SimpleEgg-Beta 0.7.1 (base 0.7.1.0 / OpenSquilla v2.16.1 @f12f6ec / 2026-12-23)',
      ).opensquilla,
    ).toBe('2.16.1')
    expect(parseDesktopVersionText('0.7.1').opensquilla).toBe('')
  })

  test('installationFilePath 在 magpie 与 OpenCode 下使用不同目录', () => {
    const magpie = _internal.installationFilePath({
      magpie: {},
      directory: path.join(os.tmpdir(), 'magpie-cfg'),
      project: { id: 'magpie' },
    })
    expect(magpie).toBe(path.join(os.tmpdir(), 'magpie-cfg', 'jiandan-tokenplan', 'installation.json'))

    const opencode = _internal.installationFilePath({
      directory: path.join(os.tmpdir(), 'user-project'),
      project: { id: 'user-project' },
    })
    expect(opencode).toContain(path.join('opencode', 'jiandan-tokenplan', 'installation.json'))
    expect(opencode).not.toContain('user-project')
  })
})

describe('loader 请求流程', () => {
  test('字符串错误码触发刷新、count_tokens 带 anthropic-version、nonce 重试、非刷新类 401 保留响应头', async () => {
    let tokenCalls = 0
    let chatCalls = 0
    let nonceCalls = 0
    const seen = []
    const server = http.createServer(async (req, res) => {
      const chunks = []
      for await (const c of req) chunks.push(c)
      const body = Buffer.concat(chunks).toString()
      seen.push({ url: req.url, headers: req.headers, body })
      const send = (status, obj, extra = {}) => {
        res.writeHead(status, { 'content-type': 'application/json', ...extra })
        res.end(JSON.stringify(obj))
      }
      if (req.url === '/api/oauth/token') {
        tokenCalls++
        const p = new URLSearchParams(body)
        if (p.get('grant_type') === 'refresh_token') {
          return send(200, { access_token: 'AT2', refresh_token: 'RT2', expires_in: 900 })
        }
        return send(400, { error: 'invalid_grant' })
      }
      if (req.url === '/api/easy_egg/v1/chat/completions') {
        if (body.includes('nonrefresh')) {
          return send(401, { error: 'MODEL_NOT_AVAILABLE', message: 'model not available' }, { 'x-custom': '1' })
        }
        if (body.includes('"nonce"')) {
          nonceCalls++
          if (nonceCalls === 1) {
            return send(
              401,
              { error: { code: 'DPOP_NONCE_REQUIRED', message: 'nonce required' } },
              { 'dpop-nonce': 'N1' },
            )
          }
          const payload = JSON.parse(Buffer.from(String(req.headers.dpop).split('.')[1], 'base64url').toString())
          return send(200, { ok: true, nonce: payload.nonce || '' })
        }
        chatCalls++
        if (chatCalls === 1) return send(401, { error: 'ACCOUNT_TOKEN_EXPIRED', message: 'expired' })
        return send(200, { ok: true, auth: req.headers.authorization })
      }
      if (req.url === '/api/easy_egg/v1/messages/count_tokens') {
        return send(200, { ok: true, anthropicVersion: req.headers['anthropic-version'] })
      }
      send(404, { error: 'not found' })
    })
    await new Promise((r) => server.listen(0, '127.0.0.1', r))
    const origin = `http://127.0.0.1:${server.address().port}`
    let saved = await makeAuth({ origin })
    const client = {
      auth: {
        async set({ body }) {
          saved = body
        },
        async lock({ path: _path }, fn) {
          return fn(saved)
        },
      },
    }
    const hooks = await pluginModule.server(
      { client, directory: path.join(os.tmpdir(), 'magpie-cfg'), magpie: {}, project: { id: 'magpie' } },
      { origin, reuseDesktopInstallation: false },
    )
    const loader = await hooks.auth.loader(async () => saved)
    const post = (suffix, payload, headers = {}) =>
      loader.fetch(`${loader.baseURL}${suffix}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...headers },
        body: JSON.stringify(payload),
      })
    try {
      const r1 = await post('/chat/completions', { model: 'm1', messages: [{ role: 'user', content: 'hi' }] })
      expect(r1.status).toBe(200)
      expect(await r1.json()).toEqual({ ok: true, auth: 'DPoP AT2' })
      expect(tokenCalls).toBe(1)
      expect(saved.access).toBe('AT2')
      expect(
        seen.find((x) => x.url === '/api/easy_egg/v1/chat/completions' && x.headers.authorization === 'DPoP AT1'),
      ).toBeTruthy()

      const r2 = await post(
        '/messages/count_tokens',
        { model: 'm1', messages: [] },
        { 'anthropic-version': '2023-06-01' },
      )
      expect(r2.status).toBe(200)
      expect((await r2.json()).anthropicVersion).toBe('2023-06-01')

      const r3 = await post('/chat/completions', { model: 'm1', nonce: true, messages: [] })
      expect(r3.status).toBe(200)
      expect((await r3.json()).nonce).toBe('N1')
      expect(nonceCalls).toBe(2)
      expect(tokenCalls).toBe(1)

      const r4 = await post('/chat/completions', { model: 'm1', nonrefresh: true, messages: [] })
      expect(r4.status).toBe(401)
      expect(r4.headers.get('x-custom')).toBe('1')
      expect(tokenCalls).toBe(1)
    } finally {
      server.close()
    }
  })
})
