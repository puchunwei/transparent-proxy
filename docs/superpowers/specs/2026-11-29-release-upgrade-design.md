# 发布版本与 `tproxy upgrade`

本设计于 2026-11-29 获批，在已有的原地升级管理器（`core/upgrade.py`）上实现。

## 目标

在 GitHub 上发布带版本号的软件包，使已安装的主机可以通过一条命令升级到指定版本。升级只重启截流服务，出口锁与 Docker 持续运行。内置健康检查及可选的站点验收均通过后确认升级，失败时恢复上一版本。

## 设计决策

| 项目 | 决策 |
| --- | --- |
| 发布来源 | GitHub Release 附件。保留 `--from CHECKOUT` 供开发和应急使用 |
| 完整性 | 归档旁发布 SHA-256 校验文件。此版采用摘要校验，不提供签名 |
| 发布方式 | 将来自 `main` 的 `v*` 标签推送后，由 GitHub Actions 发布 |
| 默认目标 | 最新稳定版。使用 `--version` 显式选择预发布版本 |
| 站点验收 | 在仅 root 可读写的主机文件中登记命令，升级时自动调用 |
| 入口 | 采用 `tproxy upgrade`，移除 `upgrade.sh` |
| 分支 | 变更合入 `main`，打标签发布 |
| 触发方式 | 手动执行，不设置定时器 |

## 发布流程

- 稳定版标签使用 `vX.Y.Z`，预发布版加上可选的 `-suffix`。`pyproject.toml` 中的 `version` 必须与标签去掉前缀 `v` 后一致。
- `scripts/build-release.py VERSION OUTDIR` 生成 `transparent-proxy-VERSION.tar.gz` 和 `transparent-proxy-VERSION.tar.gz.sha256`。归档只有一个顶层目录 `transparent-proxy-VERSION/`，内含安装器 `FILES` 引用的全部源文件、`LICENSE` 和 `RELEASE.json`。后者记录 `version`、`commit`、`release_sha256`。归档成员限普通文件和目录，所有者、权限和时间统一，使同一提交产生相同的归档。`release_sha256` 是安装清单记录的摘要，与 `upgrade.pin` 的计算结果一致，站点基线据此识别已安装的构建。
- 推送到 `main` 时，`.github/workflows/ci.yml` 运行 `./run-tests.sh`。
- 推送 `v*` 标签时，`.github/workflows/release.yml` 确认提交属于 `main` 且版本与标签一致，然后运行 `./run-tests.sh`、构建软件包并上传两个附件。带后缀的标签标为预发布版，其余标为最新版本。工作流仅使用具备 `contents: write` 权限的 `GITHUB_TOKEN`。
- 推送版本标签前，在本地运行私有词表与一致性检查。

## 主机命令

```
tproxy upgrade                        最新稳定版
tproxy upgrade --version vX.Y.Z[-s]   指定版本，可升级或降级
tproxy upgrade --from CHECKOUT        本地检出目录
  [--dry-run] [--check CMD | --no-site-check] [--check-timeout S] [--no-follow]
tproxy upgrade --status | --recover
```

`--version` 与 `--from` 互斥。`--status`、`--recover` 各自独立使用。所有操作均需要 root 权限。

### 主机设置

可选文件 `/etc/transparent-proxy/upgrade.json` 的所有者为 root，权限为 0600。

```json
{"repository": "OWNER/NAME", "check": ["/absolute/command", "arg"], "check_timeout": 900}
```

- 下载正式发行版时必须设置 `repository`，使派生仓库的用户明确选择下载来源。
- 内置健康检查通过后运行 `check`。可用 `--check` 指定本次命令，或用 `--no-site-check` 跳过站点验收。跳过状态会写入升级结果。
- 未知字段、相对命令路径或不安全的配置文件均会导致升级被拒绝。

### 下载

1. 默认通过 GitHub REST 端点 `repos/OWNER/NAME/releases/latest` 查询最新稳定版。指定 `--version` 时查询 `repos/OWNER/NAME/releases/tags/TAG`。草稿版本会被拒绝，预发布版本须按名称指定。
2. 使用 Python 标准库通过 HTTPS 下载两个附件，超时为 60 秒，大小上限为 50 MB。将归档的 SHA-256 与发布的摘要比对。
3. 将归档解压至权限为 0700 的 `/var/lib/transparent-proxy/downloads/VERSION/`。只接受同一顶层目录内的普通文件和目录。遇到绝对路径、`..`、链接或设备文件时拒绝解压。先写入临时目录，再重命名到目标位置。
4. `RELEASE.json` 必须注明请求的版本。若已解压且与发布摘要一致，则复用该版本。
5. 保留最近五个下载目录，清理时始终保留正在使用的目录。

上述步骤失败时，已部署的版本继续运行。

### 安装

将解压目录交给现有 `prepare(source=...)` 流程，后续步骤与 `--from` 相同。升级计划和状态新增 `source` 字段，可通过 `--status` 查看。发布包记录 `{"type": "release", "repository", "version", "archive_sha256"}`，本地检出记录 `{"type": "checkout", "path"}`。

## 代码变更

- `cli.py` 的 `upgrade` 子命令转交 `core.upgrade.command`。
- `core/upgrade.py` 提供 `command()` 入口、设置加载和来源记录。临时 systemd 服务运行预先复制的管理器文件 `core/__init__.py`、`core/installation.py` 和 `core/upgrade.py`，因此也能安装较旧的目标版本。
- 新增 `core/release.py`，负责查询 GitHub、下载、摘要校验、安全解压和清理过期下载。
- `core/installation.py` 将提示更新为 `tproxy upgrade`，安装文件中加入 `core/release.py`。
- 移除 `upgrade.sh`，同步更新 README、部署指南、TESTING、兼容性记录和文件清单。

## 测试

- 发布包测试覆盖最新稳定版与指定版本查询、预发布规则、拒绝草稿、摘要不符、大小上限、含目录穿越路径或链接或设备文件的归档、错误的 `RELEASE.json`、复用已验证的下载以及保留策略。通过本地模拟 HTTP 响应离线完成。
- 配置测试覆盖文件缺失、有效配置、不安全权限、未知字段及相对命令路径。
- CLI 测试覆盖参数互斥、root 权限要求和命令分派。
- 构建脚本测试验证归档可重复生成、内容与安装器的源文件集合完全一致，以及摘要文件正确。
- 已有升级测试须全部通过。

## 上线顺序

1. 合入 `main`（已完成），实现设计，运行本地全部检查并推送。
2. 将版本提升至 `0.2.0`，创建标签 `v0.2.0`，由 Actions 发布。
3. 早期主机的运行时尚未提供 `tproxy upgrade`。先用 `--from` 安装该版本，写入 `/etc/transparent-proxy/upgrade.json`，再运行 `tproxy upgrade`。发布包摘要与当前安装相同，命令应报告版本未变。

## 范围以外

签名、防止版本降级、自动升级和私有仓库令牌。
