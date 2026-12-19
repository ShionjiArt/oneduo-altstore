# OneDuo AltStore 同步源

把 [OneDuo 官方源](https://dl.oneduo.app/source.json) 自动转换成 AltStore 能识别的格式。

**AltStore 添加源：**

```
https://raw.githubusercontent.com/ShionjiArt/oneduo-altstore/main/source.json
```

## 工作方式

- GitHub Actions 每 4 小时（UTC 0/4/8/12/16/20 点的 23 分）运行 `scripts/sync.py`，拉取官方源并转换，有变化才提交。想立刻同步可以手动触发。
- 不使用任何"保活"手段（空提交、自动重新启用等）。只要上游 60 天内有更新，同步提交本身就会让定时任务保持启用；如果上游超过 60 天没动，GitHub 会停用定时任务，到 Actions 页面点 Enable workflow 即可恢复。
- 每个 App 合并为一个条目，历史版本放进 `versions`。
- 版本号、Build 号、最低系统版本、sha256 和权限（entitlements / NS*UsageDescription）都从 IPA 本身读取，以通过 AltStore 安装时的校验。
- IPA 仍从官方地址 `dl.oneduo.app` 下载，本仓库不托管安装包。`cache/ipa-meta.json` 记录已检查过的 IPA，只有文件变化时才重新下载。

手动触发同步：Actions → Sync AltStore source → Run workflow。
