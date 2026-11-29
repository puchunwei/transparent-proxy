# 快速开始

## 本地渲染

在源码目录中以普通用户运行以下命令。输入来自仓库的合成示例。

```sh
python3 cli.py render --config examples/device.v2.minimal.json --format nft
python3 cli.py render --config examples/device.v2.host-dns.json --format backend
```

## 在一次性虚拟机中试运行

准备一台仅使用 IPv4 的 Linux 虚拟机、虚拟机管理器控制台和用于检查连通性的第二个终端。安装 Python 3.10+、Xray、nftables、iproute2、curl 和 systemd。内核需支持 IPv4 TPROXY 和策略路由。后续命令在虚拟机的 root shell 中运行。

```sh
./install.sh --dry-run
./install.sh
systemctl daemon-reload
tproxy init --backend direct
tproxy doctor
tproxy render --format nft
```

将 `PROBE_URL` 设置为自己控制且可经 IPv4 访问的 HTTPS 地址。保持控制台打开，比较接管前后的响应。

```sh
curl -4 --noproxy '*' --fail --max-time 10 "$PROBE_URL"
tproxy up --trial 5m
curl -4 --noproxy '*' --fail --max-time 10 "$PROBE_URL"
```

第一次试运行保持未提交状态，用来验证回退定时器。五分钟后检查服务和连通性，并将路由及 nft 清单与初始快照比较。第二次试运行验证通过后，用 `tproxy commit` 将接管保持至本次开机结束。`tproxy off` 可提前结束试运行或停止已提交的接管。

```sh
tproxy off
curl -4 --noproxy '*' --fail --max-time 10 "$PROBE_URL"
tproxy uninstall --dry-run
```

执行 `tproxy uninstall` 并重新加载 systemd，即可卸载程序与单元。若要一并移除登记过且内容保持原样的设备文件，在卸载时使用 `tproxy uninstall --purge`。见[故障排查](troubleshooting.md)。
