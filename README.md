# GeminiSweep-Rules（双子星轻洁 · 全自动开源规则库）

无需手工维护！上传到你自己的 GitHub 公开仓库后，**GitHub Actions 每周一凌晨自动抓取上游开源社区规则**、经过防误删安检过滤后自动更新 `ownership_rules.json`。

## 3 步全自动部署（0 服务器费用）

1. 在 GitHub 新建一个公开仓库，名字填 **`GeminiSweep-Rules`**。
2. 把本文件夹里的所有文件（`base_rules.json`、`ownership_rules.json`、`scripts/sync_rules.py`、`.github/workflows/auto-sync-rules.yml`）上传 / `git push` 到仓库的 `main` 分支。
3. 在 GitHub 仓库顶部点 **Actions**，手动点一次 **`Auto Sync GeminiSweep Rules` → `Run workflow`**（之后每周一会自动跑）。

## 在双子星轻洁 App 中订阅（国内直连推荐 jsDelivr）

打开手机上的 **双子星轻洁 → 设置 → 可热更 JSON 归属与广告规则库**，填入：

```text
https://cdn.jsdelivr.net/gh/你的GitHub用户名/GeminiSweep-Rules@main/ownership_rules.json
```

点击 **「拉取热更」** 即可免重装秒同步最新规则！
