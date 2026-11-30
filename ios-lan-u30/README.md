# 本机 U30

独立的中文 iPhone 客户端，只对你填写的局域网 IPv4 做一次已签名的 `GET /v1/health`。它不是 AirSIM 官方应用，不使用原作者的 Bundle ID，也不管理原厂网页或 UFI-TOOLS。

## 它实际会做什么

- 配对使用 Noise_XX。六位码只用来打开原来的注册包，不是会话密钥。注册 JSON 只有 `local_mode`、关闭的云端开关，以及本机生成的 32 字节 `vowlan_secret`。没有中继地址、推送 token 或设备秘密。
- 控制端口和音频端口使用 Noise_NNpsk0。每次连接单独生成 32 字节 salt，再用 HKDF-SHA256 从 `vowlan_secret` 派生 PSK。握手失败就关闭连接，不会退回明文 HTTP 或明文 PCM。
- 空的 Relay 不会改用客户端自己提供的地址。公网中继，包括维护者的 `airsim-push.remotepilot.site`，会被拒绝。
- 端口签名通过后，密钥进钥匙串，再在 NNpsk0 隧道里对签名返回的控制端口做 `GET /v1/health`。音频端口只保存；本构建不打开麦克风。若以后发送 PCM，第一行仍是 `AIRSIMVWL1`，帧留在同一条隧道里。
- 界面在宽窗口分成两栏。本仓库把 iPhone Duo 解释为可变窗口，而不是主题或机型名判断。辅助功能特大字号保持单栏。
- 不拨号、不发短信、不上传反馈、不检查更新。中继默认关闭，本构建没有中继客户端。

Bundle ID 保持 `local.placeholder.lanu30`，写在 `ios-lan-u30/Config/Bundle.xcconfig`。它不是上游维护者的 `com.eric3u.airsim`。签名前可以改成你自己控制的名字。

Info.plist 里的 `ITSAppUsesNonExemptEncryption` 现在是 true，因为隧道使用 ChaCha20-Poly1305。在你的 Mac 上归档时，Xcode 会问出口合规问题；这里没有替你回答，也没有生成 IPA。

套接字外面不再是明文 HTTP。ATS 仍只放行本地网络，实际访问用的是本机 TCP。

## 本机无法完成的部分

这台云端环境没有 Xcode，也没有 Apple 签名证书。这里没有生成 IPA，单元测试二进制不能安装到 iPhone。

在 Intel Mac、macOS 13 上：

1. 安装与 macOS 13 匹配的 Xcode（可用到 Xcode 15.x），并登录你自己的 Apple ID。
2. 打开 `ios-lan-u30/LanU30.xcodeproj`。
3. 确认 `ios-lan-u30/Config/Bundle.xcconfig` 里的 `LANU30_BUNDLE_IDENTIFIER`。当前值是 `local.placeholder.lanu30`，不要改回 `com.eric3u.airsim`。你可以换成自己控制的名字。
4. 在 Signing & Capabilities 里选择你的 Team。免费个人团队只能安装到自己的设备，有效期由 Apple 决定；本仓库不代为注册或付费。
5. 用数据线连接 iPhone，选择该设备，Product → Run。或 Product → Archive 后再用 Apple Configurator / Xcode Devices 安装。导出合规提示来自 ChaCha20-Poly1305，本仓库没有代填。
6. 首次运行允许本地网络。填写设备的局域网 IPv4。在设备上打开配对窗口后，输入六位码。加密握手失败时应用会停下来，不会改用明文。

最低系统目标是 iOS 16.0。没有假设 iPhone Air 的系统版本。

## 验证

已在 Linux Swift 6.0.3 执行：

```sh
cd ios-lan-u30
swift test
python3 scripts/static_policy_check.py
```

这不代表 Xcode 归档、签名或真机查询已经成功。这里没有连接 U30，也没有生成 IPA。协议测试对上了加固插件锁定的那条转录哈希。

## 许可

本目录是 AirSIM 的非商业衍生客户端。许可见仓库根目录 `LICENSE`，地址为 <https://polyformproject.org/licenses/noncommercial/1.0.0>。

Required Notice: Copyright 2026 AirSIM contributors. AirSIM is licensed under the PolyForm Noncommercial License 1.0.0. Commercial use requires separate written permission from the copyright holder.

AirSIM 的名称、标志、签名密钥和官方发布通道不能用来表示本构建获得原项目认可。
