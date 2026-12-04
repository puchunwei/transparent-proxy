# 配置

最小 v2 设备配置为 `{"schema_version":2,"backend":"direct"}`。可以执行 `tproxy init --backend direct` 创建，也可以参考仓库内的示例。初始化会以 `0600` 权限创建文件，目标文件已存在时会拒绝覆盖。

| 字段 | 取值与含义 |
| --- | --- |
| `schema_version` | 整数 `2` |
| `backend` | `direct` 生成使用 freedom 的出站配置。`xray` 在离线渲染时需要指定绝对路径 `source_config` |
| `capture.scope` | 默认为 `all`。选择 `canary` 时仅截获 `capture.canary_uid` 发出的流量 |
| `capture.mark`、`capture.bypass_mark`、`capture.tproxy_mark`、`capture.dns_ct_mark` | 四个互不相同的非零 32 位无符号标记。接受整数或十六进制字符串 |
| `capture.tproxy_port`、`capture.divert_port`、`dns.port` | 互不相同的监听端口，范围为 1 至 65535 |
| `capture.canary_uid`、`capture.exclude_uid`、`capture.exclude_gid` | 非零数字 ID。后两项指定 v2 转发豁免的用户和组 |
| `capture.lease_seconds` | 15 至 3600 秒，默认 45 秒 |
| `capture.route_table`、`capture.rule_priority` | 策略路由表编号为 1 至 4294967295，排除 253 至 255。规则优先级为 1 至 32765。两项均默认为 10601 |
| `dns.internal_resolvers`、`dns.lease_resolvers` | 每项包含 1 至 16 个互异的 RFC 1918 IPv4 地址。两项的地址集合必须完全一致 |
| `dns.mode` | `relay` 为默认值，原样转发至获准的解析器。`split` 让 `local_domains`、引导域名、出站对端和直连路由域名使用内部解析器，其余查询通过 DoH 发送给 `public_resolver`。`fake` 还为需分流的域名返回 `fake_pool` 中的地址，让核心能够还原域名 |
| `dns.fallback` | 核心的 DNS 租约到期时，`drop`（默认）丢弃匹配授权条件的 DNS 查询，`direct` 将这些查询发送到原解析器 |
| `dns.public_resolver` | DoH 解析器的公网 IPv4 地址，核心经第一个出站访问 `https://ADDRESS/dns-query`。仅用于 `split`、`fake` |
| `dns.local_domains`、`dns.bootstrap_domains` | 交给内部解析器的 `domain:` 或 `full:` 匹配项。`local_domains` 至少需要一项。仅用于 `split`、`fake` |
| `dns.sources` | 仅用于 `split`、`fake`。默认值 `[]` 表示每次渲染时从内核路由取得主机访问各内部解析器的源 IPv4 地址，按地址去重。所有路由查询均失败时只允许回环地址 `127.0.0.1`。填写非空列表可固定最多八个源地址，回环地址始终允许。 |
| `dns.fake_pool`、`dns.search_suffixes` | 地址池须为 `198.18.0.0/15` 内的 /16 至 /24 网段。最多可指定八个解析器搜索后缀，其他名称拼接这些后缀后的查询仍由内部解析器处理。仅用于 `fake` |
| `dns.lease_probes`、`dns.health_probes` | 最多八个探针对象，含 `name`、可选的 `transport`（`udp` 或 `tcp`）和 `expect`。`expect` 可取 `fake`（`fake` 模式下应返回一个池内地址）或 IPv4 网段（每个应答地址都须落入此网段）。租约探针决定是否启用 DNS 转发，健康探针只记录结果 |
| `gateway.destinations` | 1 至 64 个互异的目标，每个对象包含 RFC 1918 IPv4 `address` 和 TCP `port`。端口 53 留给 DNS |
| `checks.local` | 最多八个互异的 HTTP(S) URL，限 `localhost` 或回环地址，不带凭据、查询参数或片段。本地检查连续失败会撤销截流 |
| `checks.public` | 最多四个互异的 HTTP(S) URL，不带凭据、查询参数或片段。失败只记录日志 |
| `expect.hostname` | `tproxy up` 开始试运行前核对本机主机名。清理和 `tproxy off` 不受此字段限制 |
| `expect.allow_container` | 默认 `false`。仅当指定容器拥有本次部署专用的网络命名空间时设为 `true`，且必须提供与之匹配的 `expect.hostname` |
| `logging.enabled` | 默认 `false`。设为 `true` 后，截流期间采样主机防火墙判定并对核心错误分类。各采样范围的元数据最多保留 14 天或 32 MiB |
| `exclusions.networks`、`exclusions.hosts` | 在内置私有和特殊地址范围之外，最多可另设 64 个规范的 IPv4 CIDR 网段和 32 个免于截流的主机名。激活前将主机名解析为 IPv4，解析失败则拒绝激活，保持当前网络状态 |
| `listeners.socks` | 核心可提供私有 SOCKS 监听。`address` 须位于 10/8、100.64/10、169.254/16、172.16/12 或 192.168/16，`port` 须与其他监听端口不同 |
| `listeners.preserve_source_inbounds` | 仅用于 `xray` 后端。保留源配置中的 HTTP 和 SOCKS 入站，与透明监听同时运行 |
| `audit.expected_exit_ip`、`audit.trace_url` | 被截流流量预期使用的公网 IPv4 出口，以及返回 `ip=ADDRESS` 行的 HTTPS 地址。截流监督进程每分钟采样一次，结果写入 `audit.json` |
| `policy_update_file` | 仅用于 `xray` 后端。指定由 `tproxy maintenance` 写入的维护记录绝对路径，该文件必须归 root 所有，权限为 `0600` |
| `rules_file` | 可选的独立路由规则文件绝对路径，适用于配置了 `policy_update_file` 的 v2 Xray 设备。[格式与发布](docs/rules.md) |

`split` 和 `fake` 使用 `geoip:private`，须安装 Xray 地理数据文件。核心以 `capture.exclude_uid` 和 `capture.exclude_gid` 指定的身份运行，仅持有 `CAP_NET_ADMIN`、`CAP_NET_RAW` 和 `CAP_NET_BIND_SERVICE`。它从标准输入读取配置，渲染文件仅对 root 可读。DNS 转发会放行该身份的请求，使核心还原 FakeDNS 域名后可以查询真实解析器。请选择没有其他进程使用的 ID。校验器会拒绝未知字段，以及所选 DNS 模式用不到的字段。[默认值](core/config.py) · [直连示例](examples/device.v2.minimal.json) · [主机 DNS 示例](examples/device.v2.host-dns.json) · [网关示例](examples/device.v2.gateway.json)

默认标记、监听端口和策略路由编号与旧部署一致，便于逐个替换组件。预检发现其中任何资源仍在使用时会拒绝启动试运行。内置出口锁仅接受默认的 `capture.mark`、`capture.bypass_mark` 和 `capture.tproxy_mark`。如果存在 `/etc/transparent-proxy/settings.json`，`tproxy up` 会拒绝这三个标记的其他值。

## 后端源配置与维护窗口

对于 `backend: xray`，`source_config` 指向运维人员的 Xray 配置。文件须归 root 所有、权限为 `0600`，其中含有节点凭据，应保存在仓库外。试运行根据它生成运行配置，加入透明监听，并为每个出站打标。源配置或设备配置发生变化会触发撤销截流。

在接管期间切换源配置，先设置 `policy_update_file` 并执行 `tproxy maintenance --allow NEW_SOURCE_SHA256 --seconds 120`。在窗口内原子替换源文件，重启 `tproxy-core.service`。核心会核对接管事务，要求维护窗口同时授权原先准备好的源配置摘要和替换后的摘要。需要回退时，在这两个摘要仍有效的窗口内恢复原配置并重启核心。窗口结束后，监听、源配置和本地健康检查按常规条件决定截流租约是否续期。每次重启核心后都要验证真实流量路径。

启用独立规则文件后，维护记录授权的是源文件和规则文件的组合摘要。日常规则变更请使用 `tproxy rule apply`，由工具计算摘要并验证发布结果。[规则发布](docs/rules.md)

## 开机启动、出口锁与 Docker 网络

`tproxy up` 和 `tproxy commit` 在当前开机周期生效。要开机自动接管，先使用已安装的设备配置完成试运行并提交，在接管仍活动时运行 `tproxy enable`。该命令将设备 SHA-256 固定到 `/etc/transparent-proxy/durable.json`，在 `lifecycle.json` 中记录持久启动意图，并启用 `tproxy-boot.service`、`tproxy-gate.service` 和 `tproxy-network.service`。每次开机时，开机服务在预启动步骤授权本次开机标识、PID 1 和网络命名空间。已安装的设备配置与授权摘要一致时才启动接管。修改设备后，应重新试运行并启用持久启动。`tproxy disable` 可撤销持久启动意图。`tproxy off` 停止接管并撤销此意图。持久接管仍启用时，`tproxy uninstall` 会拒绝卸载。

`tproxy-gate.service` 先于 Docker 运行。启用持久接管时，它根据 `/etc/transparent-proxy/settings.json` 设置完整出口锁。关闭持久接管时，显式 Docker 模式只保留受保护网络的出口锁，其他模式不设锁。服务退出后锁仍有效，重新应用时在单次事务中替换表。安装器提供的 Docker drop-in 只约定启动顺序。若站点要求出口锁就绪后才允许 Docker 启动，应另外配置带 `Requires=tproxy-gate.service` 的 drop-in。

在显式 Docker 模式（`host_lock.docker_mode: explicit`）下，`tproxy-network.service` 会在核心启动前创建或核验 `host_lock.proxy_network` 描述的受管内部 Docker 网络，使显式监听能够绑定到该网络的网关地址。

## 输入与输出

`--config` 选择设备配置，安装后的默认路径为 `/etc/transparent-proxy/device.json`。`render --source FILE` 可以为外部源或 v1 渲染另选源文件。`render --format nft` 输出 nft 文本，`--format backend` 输出规范化 JSON，默认格式输出包含两者的 JSON 对象。

`render --diff FILE` 将所选格式的输出与已保存的渲染结果逐字节比较，并打印摘要。内容相同时退出码为零。请以相同格式保存两侧结果。使用外部源时，为渲染结果设置私有权限。现场命令需要使用已安装的配置和系统根前缀。[迁移](docs/migration.md)

`init --from V2_DEVICE` 注册已准备并通过校验的 v2 设备配置。`migrate-config --from V1_DEVICE` 输出 v2 草稿以及覆盖每个旧版键的分类报告。只有指定 `--write NEW_FILE` 且目标尚不存在时才会写入。新文件权限为 `0600`，目标或父目录是符号链接时会拒绝写入。
