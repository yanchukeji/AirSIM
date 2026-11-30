# 本机 U30

独立的中文 iPhone 客户端，只对你填写的局域网 IPv4 做一次已签名的 `GET /v1/health`。它不是 AirSIM 官方应用，不使用原作者的 Bundle ID，也不管理原厂网页或 UFI-TOOLS。

## 它实际会做什么

- 只接受局域网字面 IPv4。打开应用不会自动连接。
- 「填入 USB 地址与 R23 端口」把 `192.168.78.1`、配对 `8580`、控制 `8581`、音频 `8582` 写入表单。这是当前这台已安装 airsim-mu300 R23 的设备地址，仍然要点「读取配对窗口并配对」才会发请求。
- 配对使用仓库里已有的 `/pair/v1/info` 和 `/pair/v1/claim`。注册 JSON 只有 `local_mode`、关闭的云端开关，以及本机生成的 VoWLAN 密钥。没有中继地址、推送 token 或设备秘密。
- 端口签名通过后，密钥进钥匙串，再对签名返回的控制端口做 `GET /v1/health`。
- 界面在宽窗口分成两栏。本仓库把 iPhone Duo 解释为可变窗口，而不是主题或机型名判断。辅助功能特大字号保持单栏。
- 不拨号、不发短信、不上传反馈、不检查更新。中继默认关闭，本构建没有中继客户端。

明文 HTTP 是协议本身：Android 端 `VoWLANControlGateway` 在局域网上接收 HMAC 签名的 HTTP，而不是 TLS。Info.plist 只打开 `NSAllowsLocalNetworking`。

## 本机无法完成的部分

这台云端环境没有 Xcode，也没有 Apple 签名证书。这里没有生成 IPA，单元测试二进制不能安装到 iPhone。

在 Intel Mac、macOS 13 上：

1. 安装与 macOS 13 匹配的 Xcode（可用到 Xcode 15.x），并登录你自己的 Apple ID。
2. 打开 `ios-lan-u30/LanU30.xcodeproj`。
3. 修改 `ios-lan-u30/Config/Bundle.xcconfig` 里的 `LANU30_BUNDLE_IDENTIFIER`，改成你自己控制的名字。占位值 `local.placeholder.lanu30` 不能冒充原作者。
4. 在 Signing & Capabilities 里选择你的 Team。免费个人团队只能安装到自己的设备，有效期由 Apple 决定；本仓库不代为注册或付费。
5. 用数据线连接 iPhone，选择该设备，Product → Run。或 Product → Archive 后再用 Apple Configurator / Xcode Devices 安装。
6. 首次运行允许本地网络。填写设备的局域网 IPv4、你已确认的控制端口，以及在设备上生成的配对密钥。

最低系统目标是 iOS 16.0。没有假设 iPhone Air 的系统版本。

## 验证

已在 Linux Swift 6.0.3 执行：

```sh
cd ios-lan-u30
swift test
python3 scripts/static_policy_check.py
```

这不代表 Xcode 归档、签名或真机查询已经成功。当前原厂 Android 系统没有已证实的兼容网关，查询预期会失败。

## 许可

本目录是 AirSIM 的非商业衍生客户端。许可见仓库根目录 `LICENSE`，地址为 <https://polyformproject.org/licenses/noncommercial/1.0.0>。

Required Notice: Copyright 2026 AirSIM contributors. AirSIM is licensed under the PolyForm Noncommercial License 1.0.0. Commercial use requires separate written permission from the copyright holder.

AirSIM 的名称、标志、签名密钥和官方发布通道不能用来表示本构建获得原项目认可。
