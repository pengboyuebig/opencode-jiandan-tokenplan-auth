// 简蛋 TokenPlan 上游共享常量（与简蛋桌面端 OpenSquilla TokenPlan 客户端一致）
import fs from 'node:fs'
import path from 'node:path'

export const PROVIDER_ID = 'jiandan'
export const PROVIDER_NAME = '简蛋 TokenPlan'
export const PLUGIN_VERSION = '0.1.0'

export const DEFAULT_ORIGIN = 'https://tokenrhythm.studio'

// OAuth client_id（桌面端 token_plan_auth.CLIENT_ID）
export const OAUTH_CLIENT_ID = 'simple-egg-desktop'
// TokenPlan 登录 scope（桌面端 DEFAULT_OAUTH_SCOPES）
export const OAUTH_SCOPES = 'profile.read models.access session.revoke offline_access plan.read plan.manage'

// X-Client-App 请求头（桌面端 build_resource_headers / _device_headers）
export const CLIENT_APP_HEADER = 'simpleegg'

// OAuth 接口
export const OAUTH_AUTHORIZE_ENDPOINT = '/api/oauth/authorize'
export const OAUTH_TOKEN_ENDPOINT = '/api/oauth/token'
// 当前账号资料（登录后读取昵称/手机号，用于账号命名）
export const ACCOUNT_ENDPOINT = '/api/v1/oauth/account'

// TokenPlan 模型接口（DPoP 授权路径）
export const PLAN_API_PREFIX = '/api/easy_egg/v1'
export const PLAN_MODELS_ENDPOINT = `${PLAN_API_PREFIX}/models`
// 套餐 / 额度接口
export const PLAN_ENDPOINT = '/api/payments/os/v1/getMyPlan'
export const LIST_PLANS_ENDPOINT = '/api/os/v1/listPlans'
// 公开模型目录（无需登录）
export const PUBLIC_MODELS_ENDPOINT = '/api/models'

// 默认本地回调（端口 0 表示由系统分配空闲端口，避免与其他程序冲突）
export const DEFAULT_CALLBACK_PORT = 0
export const DEFAULT_CALLBACK_PATH = '/oauth/callback'
export const DEFAULT_LOGIN_TIMEOUT_MS = 300_000

// 账号级缓存 TTL
export const MODELS_TTL_MS = 5 * 60 * 1000
export const PLANS_TTL_MS = 10 * 60 * 1000

/** 桌面端 _device_headers 等价实现：OAuth / 上游接口必带的设备标识头 */
export function deviceHeaders(env = process.env) {
  const platform = typeof process !== 'undefined' ? process.platform : 'win32'
  const sysOs = platform === 'win32' ? 'Windows' : platform === 'darwin' ? 'macOS' : 'Linux'
  const node =
    platform === 'win32' ? env.COMPUTERNAME || env.USERNAME || '' : env.HOSTNAME || ''
  const devName = node ? `Jiandan Desktop (${node})` : 'Jiandan Desktop'
  return {
    'x-tokenrhythm-device-name': devName.slice(0, 80),
    'x-tokenrhythm-device-os': sysOs,
  }
}

let cachedUA = ''

/** 尽力从本机简蛋安装目录 VERSION.txt 解析 UA；失败返回内置兜底值。 */
export function detectDesktopUA(env = process.env) {
  if (cachedUA) return cachedUA
  const fallback = 'SimpleEgg/0.7.1 OpenSquilla/2.16.1'
  try {
    const candidates = []
    if (env.SIMPLEEGG_VERSION_FILE) candidates.push(env.SIMPLEEGG_VERSION_FILE)
    if (process.platform === 'win32') {
      const local = env.LOCALAPPDATA || ''
      if (local) {
        candidates.push(path.join(local, '@openegg', 'desktop-beta', 'VERSION.txt'))
        candidates.push(path.join(local, '@openegg', 'desktop', 'VERSION.txt'))
        candidates.push(path.join(local, 'SimpleEgg Beta', 'resources', 'VERSION.txt'))
      }
      for (const pf of [env['ProgramFiles(x86)'], env.ProgramFiles]) {
        if (!pf) continue
        candidates.push(path.join(pf, 'SimpleEgg Beta', 'SimpleEgg Beta', 'VERSION.txt'))
      }
    } else if (process.platform === 'darwin') {
      candidates.push('/Applications/SimpleEgg Beta.app/Contents/Resources/VERSION.txt')
      candidates.push('/Applications/SimpleEgg.app/Contents/Resources/VERSION.txt')
    }
    for (const file of candidates) {
      if (!file || !fs.existsSync(file)) continue
      const text = String(fs.readFileSync(file, 'utf8')).trim()
      if (!text) continue
      // 例：SimpleEgg-Beta 0.7.1 (base 0.7.1.0 / OpenSquilla v2.16.1 @f12f6ec / ...)
      const app = text.match(/SimpleEgg(?:-Beta)?\s+v?([\d.]+)/i)
      const osq = text.match(/OpenSquilla\s+v?([\d.]+)/i)
      const ver = app ? app[1] : /^v?([\d.]+)/.exec(text)?.[1]
      if (!ver) continue
      cachedUA = `SimpleEgg/${ver} OpenSquilla/${osq ? osq[1] : '2.16.1'}`
      return cachedUA
    }
  } catch {
    // 忽略：回退兜底 UA
  }
  cachedUA = fallback
  return cachedUA
}

/** 规范化站点 origin：只接受 http(s)，去掉路径与查询串。 */
export function normalizeOrigin(value) {
  const raw = typeof value === 'string' && value.trim() ? value.trim() : DEFAULT_ORIGIN
  let u
  try {
    u = new URL(raw)
  } catch {
    throw new Error(`简蛋站点地址无效：${raw}`)
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    throw new Error('简蛋站点地址必须是 http(s)')
  }
  if (u.username || u.password) throw new Error('简蛋站点地址不能带用户名密码')
  return u.origin
}
