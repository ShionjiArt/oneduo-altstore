# OneDuo AltStore 同步源

把 [OneDuo 官方源](https://dl.oneduo.app/source.json) 自动转换成 AltStore 能识别的格式。

**AltStore 添加源：**

```
https://raw.githubusercontent.com/ShionjiArt/oneduo-altstore/main/source.json
```

## 工作方式

- GitHub Actions 每 30 分钟运行 `scripts/sync.py`，拉取官方源并转换，有变化才提交。
- 每个 App 合并为一个条目，历史版本放进 `versions`。
- 版本号、Build 号、最低系统版本、sha256 和权限（entitlements / NS*UsageDescription）都从 IPA 本身读取，以通过 AltStore 安装时的校验。
- IPA 仍从官方地址 `dl.oneduo.app` 下载，本仓库不托管安装包。`cache/ipa-meta.json` 记录已检查过的 IPA，只有文件变化时才重新下载。

手动触发同步：Actions → Sync AltStore source → Run workflow。
