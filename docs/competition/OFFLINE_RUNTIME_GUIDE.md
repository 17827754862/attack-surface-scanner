# 离线运行与镜像重建说明

本仓库不附带旧版预构建镜像。原离线镜像生成于 2026-11-17，早于统一蓝色界面、
报告主题自动重建、四种 Agent 模式与审核 Agent 等最终改动，继续随包分发会导致界面与
源码不一致。

## 联网环境首次启动

1. 安装并启动 Docker Desktop，确认 `docker compose version` 可用。
2. 进入仓库根目录。
3. 运行 `.\start.bat`。
4. 首次启动会依据 `.env.example` 自动创建 `.env`，并下载/构建当前版本镜像。
5. 浏览器访问 `http://127.0.0.1:3000`，默认本地账号为 `admin / admin`。

## 需要完全离线时

请先在一台可联网机器上进入最终源码目录，构建当前版本镜像后再重新生成离线包：

```powershell
docker compose --profile dvwa --profile mock build
.\scripts\make_offline_bundle.ps1 -BundleDir offline-bundle
```

如需主机漏洞扫描，再追加 `-IncludeOpenVAS`。生成的 `offline-bundle` 应使用同一天构建的
最终源码配套保存，不要复用 2026-11-17 的旧镜像。

## OpenVAS

默认 `start.bat` 不启动 OpenVAS。需要主机漏洞扫描时使用 `start-full.bat`，或先将
`.env` 中的 `OPENVAS_ENABLED` 改为 `true`。首次启动仍需等待漏洞库 feed 初始化。
