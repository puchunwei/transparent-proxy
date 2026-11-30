# transparent-proxy · 支持 Linux，macOS 已列入计划

transparent-proxy 在 Linux 主机上接管符合条件的 IPv4 TCP 和 UDP 连接，也可以将主机 DNS 查询转交给本机 Xray 核心。使用直连配置可以沿用主机原来的出口测试接管效果。要通过自己的上游转发流量，请提供私有 Xray 配置。[在主机上部署 DNS 和透明代理](docs/deploy-host.md)

安装 Python 3.10 或更高版本后，普通用户可在仓库目录里预览示例生成的 nft 规则和后端配置。

```sh
python3 cli.py render --config examples/device.v2.minimal.json --format nft
python3 cli.py render --config examples/device.v2.minimal.json --format backend
```

| 配置 | 离线生成 | 现场试运行 |
| --- | --- | --- |
| v2 主机 IPv4 直连截流 | 支持 | 需要使用 systemd 和 Xray 的 Linux 主机 |
| v2 主机 DNS，支持 `relay`、`split`、`fake` | 支持 | 截流监督进程负责续租并报告 DNS 健康状态 |
| v2 外部 Xray 配置，支持显式监听、排除项、出口审计和维护窗口 | 支持 | 同上，源配置须为 root 所有的私有文件 |
| v2 网关目标 | 支持 | 启动预检会拒绝此配置 |
| v1 设备 | 使用运维人员独立提供的设置进行兼容性渲染 | 使用独立的旧版部署 |

`tproxy migrate-config --from V1_DEVICE` 输出 v2 草稿，逐项说明公开版已支持的旧配置键和仍缺少的能力。默认只输出到终端。

首次部署建议在有独立控制台的临时虚拟机中执行 `./install.sh`，并单独提供可信的 Xray 可执行文件。安装器提供五个 systemd 服务，分别负责出口锁、Docker 网络、后端、开机启动和截流，另有一份用来约束 Docker 启动顺序的 drop-in。截流监督进程按配置同时运行 DNS、出口检查和流量日志采集。仓库保留的 `install.py` 描述旧版安装布局。两套安装器使用同一个程序库目录，演练迁移时请使用干净的虚拟机。[迁移说明](docs/migration.md)

在已部署主机上执行 `tproxy upgrade` 可升级到已发布的版本。如果新版本启动后未通过健康检查，升级器会自动回退。[原地升级](docs/deploy-host.md#upgrade-in-place)

试运行默认持续十分钟。确认连通性后，执行 `tproxy commit` 将本次接管保留到本次开机结束，再执行 `tproxy enable` 让已验证的设备配置随系统启动。`tproxy off` 会清理本工具持有的截流资源。[快速入门](docs/quickstart.md) · [兼容性记录](docs/compatibility.md)

[配置](CONFIGURATION.md) · [规则](docs/rules.md) · [设计](DESIGN.md) · [测试](TESTING.md) · [安全](SECURITY.md) · [故障排查](docs/troubleshooting.md) · [迁移](docs/migration.md)
