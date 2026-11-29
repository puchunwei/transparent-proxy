# 在 Linux 宿主机上部署 DNS 与透明代理

本例通过运维人员提供的 Xray 配置接管宿主机上符合条件的 IPv4 TCP 和 UDP 连接，同时转发发往指定内网解析器的 UDP 和 TCP DNS 请求。核心监听回环地址。共享宿主网络命名空间的应用走相同链路。经宿主转发的局域网流量和独立网络命名空间中的容器，需要单独部署或配置显式客户端代理。

## 准备主机

准备一台支持 systemd、IPv4 TPROXY 和策略路由的 Linux 虚拟机。安装 Python 3.10+、Xray 及所需资源、nftables、iproute2、util-linux（`setpriv`）、curl 和 dig。首次试运行时保留控制台。选择尚未使用的核心 UID、GID 和监听端口，确认主机实际使用的内网 DNS 可达。运行时遇到 IPv6 默认路由会拒绝接管。捕获范围、标记、排除项和 DNS 模式见[配置参考](../CONFIGURATION.md)。

在新主机上，从可信的源码目录以 root 执行以下命令。运维配置保存在公开仓库之外。将 `/secure/operator/xray-source.json` 替换为自己的有效 Xray 客户端配置，包含出站、路由以及必要的上游凭据。

```sh
umask 077
T=/usr/local/bin/tproxy
./install.sh --dry-run
./install.sh
systemctl daemon-reload
install -d -m 700 /root/tproxy-site
install -d -m 755 /etc/transparent-proxy
install -m 600 -o root -g root /secure/operator/xray-source.json /etc/transparent-proxy/xray-source.json
install -m 600 examples/device.v2.private-host.json /root/tproxy-site/device.v2.json
```

编辑私有副本，将 `expect.hostname` 设置为 `uname -n` 的输出，选择核心 UID/GID，并把两处示例解析器地址改为当前主机实际使用的 RFC 1918 地址。使用本地 stub 的主机应将上游 DNS 发往该解析器。在源配置中设置默认上游，并核对直连路由。[示例设备](../examples/device.v2.private-host.json)启用 DNS 转发。需要区分本地和公共解析器时选 `split`，需要地址池应答和域名还原时选 `fake`，两者都需填写站点对应字段。见 [DNS 配置](../CONFIGURATION.md)。

```sh
"$T" init --from /root/tproxy-site/device.v2.json
"$T" doctor
"$T" render --format nft > /root/tproxy-site/preview.nft
```

本例保留可选出口锁的默认未配置状态。接管停止后，系统可恢复普通路由。要求失效时阻断外网的站点需要设置并验证出口锁，放行实际使用的上游。DNS 租约失效时，`fallback` 决定如何处理发往指定解析器的查询。见[出口锁配置](../CONFIGURATION.md)。

## 验证试运行

在同一 root shell 中设置以下变量。选择能够由该解析器回答的域名，以及站点批准、响应中含 `ip=ADDRESS` 行的 HTTPS trace 地址。填入期望的上游公网 IPv4，逐个验证站点登记的端点。探针匿名访问 trace 路径。

```sh
RESOLVER=10.23.0.53
DNS_NAME=service.example.test
TRACE_URL=https://trace.example.test/cdn-cgi/trace
EXPECTED_EXIT=203.0.113.10
ip -4 rule show > /root/tproxy-site/rules.before
nft list tables > /root/tproxy-site/tables.before
dig +time=3 +tries=1 @"$RESOLVER" "$DNS_NAME" A
"$T" up --trial 10m
systemctl is-active tproxy.service
systemctl is-active tproxy-core.service
"$T" observe
journalctl -b -u tproxy.service -n 30 --no-pager
dig +time=3 +tries=1 @"$RESOLVER" "$DNS_NAME" A
dig +tcp +time=3 +tries=1 @"$RESOLVER" "$DNS_NAME" A
getent ahostsv4 "$DNS_NAME"
curl -q -4fsS --noproxy '*' --max-time 15 "$TRACE_URL" |
  grep -Fx "ip=$EXPECTED_EXIT"
```

将 DNS 回答与站点预期记录比对，确认当前 DNS 日志出现 `enabled`，再执行应用和 UDP 检查。出口 IP 一致能验证对应的 HTTP 请求。任一必检项失败时执行 `"$T" off`，核对原有连通性。首次试运行可等待定时器到期，逐项比较原始路由、nft 表名、DNS 和业务状态，演练恢复。

## 启用并验证开机启动

回退后重新开启试运行并复测。确认连接可用，趁试运行仍然有效执行以下命令。

```sh
"$T" commit
"$T" enable
systemctl is-enabled tproxy-boot.service
systemctl is-enabled tproxy-gate.service
```

准备好控制台和站点恢复流程后安排重启。重新连接后逐个用 `systemctl is-active` 核对五个服务 `tproxy-gate`、`tproxy-network`、`tproxy-core`、`tproxy-boot`、`tproxy`。用 `journalctl -b -u tproxy-boot.service` 核对本次开机授权，再测 DNS、出口、UDP 和应用。启动程序会核验设备摘要、PID 1 和命名空间身份，遇到授权冲突或残留资源会拒绝启动。

需要事件采样时，在设备配置中加入 `"logging": {"enabled": true}`。截流监督进程的子进程将宿主防火墙判决元数据和核心错误类别采样写入 `/var/lib/transparent-proxy/events`。分别检查主机和代理状态文件的更新时间。定期出口验证使用站点的 `audit.trace_url` 和 `audit.expected_exit_ip`。

按已启用功能检查 `/var/lib/transparent-proxy` 下的 `dns-lease.json`、`dns-health.json`、`logging.json` 和 `audit.json`。确认 `generation` 与 `tproxy observe` 所示接管标识一致，`ok` 为 true，`at` 时间足够近。DNS 租约在七秒后到期，日志进程每秒检查工作进程，DNS 健康和出口审计约每分钟运行一次。最后用真实流量验证截流、解析和出口。

<a id="upgrade-in-place"></a>

## 原地升级

GitHub Release 提供 `transparent-proxy-VERSION.tar.gz` 和 `.sha256` 文件。在 `/etc/transparent-proxy/upgrade.json` 中登记仓库与可选的站点验收命令，文件由 root 所有，权限为 0600。

```json
{"repository": "OWNER/transparent-proxy", "check": ["/root/tproxy-site/acceptance.sh"], "check_timeout": 900}
```

下载包必须匹配发布的 SHA-256。程序只解包普通文件和目录到 `/var/lib/transparent-proxy/downloads/`。下载失败时保留原安装。已提交的接管或停止接管的主机可以升级，试运行期间会拒绝升级。

### 从 v0.2.2 升至 v0.3.0

先升到 v0.2.3。每次升级执行的是升级前已安装的管理器副本。v0.2.2 管理器拒绝移除正在运行或已启用的单元。v0.2.3 保留十二个单元，同时安装支持七个辅助单元退役和回退恢复的管理器。

先让站点验收脚本同时支持两种布局。以下命令以 root 运行，默认等待本次升级完成。终端断开或使用 `--no-follow` 时，通过 `"$T" upgrade --status` 核对启动时输出的 `id`。`staged` 或 `running` 表示仍需等待。出现 `refused`、`rolled_back` 或 `rollback_failed` 时停在当前版本，检查记录的错误和验收详情。

**第一步**：安装过渡版，核实结果。

```sh
T=/usr/local/bin/tproxy
"$T" upgrade --version v0.2.3
"$T" upgrade --status
```

确认本次事务为 `state: upgraded`、`source.version: v0.2.3`，且十二单元布局的站点验收通过后继续。持久接管运行时逐个确认两个服务的状态，并重复上述 DNS、出口和应用探测。

```sh
systemctl is-active tproxy.service
systemctl is-active tproxy-core.service
```

**第二步**：从过渡版升级至五服务版本。

```sh
"$T" upgrade --version v0.3.0
"$T" upgrade --status
```

确认 `state: upgraded`、`source.version: v0.3.0` 和站点验收均符合预期。标准安装的单元包括 `tproxy.service`、`tproxy-core.service`、`tproxy-gate.service`、`tproxy-network.service` 和 `tproxy-boot.service`。接管运行时用 `observe` 验证本次接管标识并重测流量。

```sh
systemctl list-unit-files 'tproxy*.service' 'tproxy*.timer' --no-pager
"$T" observe
```

第二步开始前，管理器会记录辅助服务的活动状态、定时器状态，以及持久或仅本次开机生效的启用链接。站点检查由 `TPROXY_RELEASE` 获得安装版本摘要，由 `TPROXY_ACCEPTANCE_SINCE` 获得本阶段起始时间。回退时使用上一个版本的摘要，并通过独立的 `TPROXY_UPGRADE_DIR` 保存该次验收记录。

### 其他升级选项

`"$T" upgrade --version TAG --dry-run` 可预览指定版本，`"$T" upgrade` 选择最新稳定版，`"$T" upgrade --from /path/repo` 安装可信的本地源码。

升级由临时 `tproxy-upgrade-ID.service` 执行，终端关闭后仍继续。管理器停止接管相关服务、替换文件、重新加载 systemd，并通过持久化启动流程恢复接管。出口锁、Docker 网络服务及 Docker 持续运行，出口规则有变更时以单个事务替换。管理器验证接管、DNS 租约、配置的监听器、新的出口审计样本以及服务连续稳定运行 15 秒，随后以 root 运行站点 `check` 并丢弃其输出。`TPROXY_RELEASE` 是新版本摘要，`TPROXY_UPGRADE_DIR` 是该次升级的私有目录。`--check COMMAND` 只替换本次检查，`--no-site-check` 会在结果中记录跳过。失败或收到停止请求时恢复上一版文件和接管。切换过程中宿主会短时失去接管，由出口锁阻断原生外连。`/var/lib/transparent-proxy/upgrades/` 记录安装来源。升级中主机重启后，用 `"$T" upgrade --recover` 恢复上一版。

维护者在 `pyproject.toml` 中设置 `version`，提交到 `main`，推送 `vX.Y.Z` 标签（预发行可用 `vX.Y.Z-rc1`）。发布流程校验标签提交属于 `main` 且版本一致，运行公开测试，再由 `scripts/build-release.py` 构建并创建发行版。

退役接管及其开机配置时运行 `"$T" off`，验证原有连通性后执行 `"$T" uninstall --dry-run`。常规卸载保留私有配置。分发公开项目时随附 [MIT 许可证](../LICENSE)，凭据、真实设备配置、渲染结果、审计记录和运行日志应保存在自己的受控存储中。
