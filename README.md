# 简蛋 TokenPlan 供应商插件

给 magpie（也兼容 OpenCode v1）用的供应商插件：用简蛋账号登录，把简蛋 TokenPlan 套餐里的模型接入 magpie。

## 登录方式

- 在 magpie 的「插件 → 已安装」里添加本文件夹（或运行 `magpie plugin add ./`），然后在「简蛋 TokenPlan」供应商那一行点登录。
- 终端：`magpie plugin add ./`，再 `magpie plugin login jiandan`。
- 登录使用 OAuth 授权码 + PKCE + DPoP：插件在本机起一个回环地址接收回调，浏览器里登录简蛋后自动完成，不需要手动复制 token。
- 登录信息保存在 magpie 的 `plugin-auth.json`（权限 600），包含访问令牌、刷新令牌和 DPoP 密钥；token 到期前由 magpie 自动续期。

## 模型与额度

- 模型列表按账号实时从简蛋 TokenPlan 读取（`/api/easy_egg/v1/models`），未登录时显示内置的默认列表。
- 请求经插件转成 DPoP 签名的 `Authorization: DPoP <token>`，发往 `https://tokenrhythm.studio/api/easy_egg/v1`。
- 用量卡片通过 `getMyPlan` + `listPlans` 显示套餐名称、剩余积分 / 总额度与到期时间。

## 插件选项（可选）

在 `plugins.json` 里该项的 `options` 中设置：

```json
{ "origin": "https://tokenrhythm.studio", "callbackPort": 0, "loginTimeoutMs": 300000 }
```

- `origin`：简蛋站点地址，默认生产环境 `https://tokenrhythm.studio`（测试线路为 `https://lane.tokenrhythm.studio`）。
- `callbackPort`：本地回调端口，默认 `0` 由系统分配；被占用时也会自动改用空闲端口。
- `loginTimeoutMs`：等待浏览器登录的超时时间（毫秒），默认 5 分钟。
