# 路由规则

在 v2 Xray 设备上，`rules_file` 单独存放直连、代理和阻断条目。节点凭据仍由 `source_config` 管理。可以从[规则示例](../examples/rules.example.json)开始。

## 启用

在设备配置中设置下面两个字段。示例为 JSON 对象片段，需与现有字段合并。

```json
{
  "rules_file": "/etc/transparent-proxy/rules.json",
  "policy_update_file": "/etc/transparent-proxy/policy-update.json"
}
```

请将设备、源配置、维护记录和规则文件放在各自独立的路径，规则文件所在目录须由 root 控制。规则文件可在第一次发布时创建。已有文件须归 root 所有，禁止组和其他用户写入。工具写出的文件权限为 `0600`。

增加这两个字段属于设备变更。按[主机部署流程](deploy-host.md)重新试运行，验证业务连通性后执行 `tproxy commit`、`tproxy enable`。以后编辑规则文件可以使用下面的发布流程。

**启用后不要降级到 v0.4.0 之前的版本。** 旧版本不认识 `rules_file` 字段，会拒绝设备配置，接管无法启动。用 `tproxy upgrade --version` 降级时，新装的旧版本通不过健康检查，升级器会回退到当前版本。需要回到旧版本时，先从设备配置中移除 `rules_file`，重新试运行并启用。

## 文件格式

`version` 必须是整数 `1`。三个可选列表分别为 `direct`、`proxy` 和 `block`。可选字符串 `proxy_outbound` 指定源配置中的代理出口 tag，缺省使用首个出站。代理出口必须具有代理协议。直连使用 tag 为 `direct` 的 freedom 出站。阻断优先使用已有 blackhole 出站，按需创建 `tproxy-rules-block`。

| 条目 | 含义 |
| --- | --- |
| `full:api.example.cn` | 只匹配该域名 |
| `domain:example.cn` | 匹配该域名及其子域 |
| `keyword:example` | 域名包含指定字符串 |
| `geosite:cn` | 按 Xray 的域名数据集匹配 |
| `192.0.2.8`、`10.23.0.0/16` | IPv4 主机或网络。单地址规范化为 `/32`，网络须使用网络地址 |
| `geoip:cn` | 按 Xray 的地址数据集匹配 |

文件最多 1 MiB，三个列表合计最多 4096 项。条目转为小写后须唯一，跨列表也会检查重复项。DNS 使用 `split` 或 `fake` 时，直连列表仅接受 `full:`、`domain:`、IPv4 和 `geoip:`，以便为直连域名选择内部解析器。

**越具体越优先。** 匹配顺序依次为精确域名、域名后缀、关键词、geosite、IPv4 网络、geoip。域名后缀的标签越多越靠前，IPv4 前缀越长越靠前。同级按名称或网络地址排序。例如，同时配置 `direct: ["domain:example.cn"]` 和 `proxy: ["full:api.example.cn"]` 时，`api.example.cn` 走代理，其余匹配该后缀的域名直连。生成的规则排在源配置已有规则之前。渲染器的内部 DNS 和网关规则排在两者前面。

## 日常发布

```sh
tproxy rule add direct domain:example.cn
tproxy rule add proxy full:api.example.cn
tproxy rule list --pending
tproxy rule diff
tproxy rule apply --dry-run
tproxy rule apply
```

`add` 和 `remove` 修改同目录的 `.pending` 文件，同一列表重复添加按成功处理。移动条目时先 `remove`，再 `add` 到目标列表。`rule list` 查看生效文件，`rule discard` 丢弃待发布改动。普通用户可用 `tproxy rule diff --rules FILE` 离线比较合成文件。

`apply --dry-run` 合并配置、运行 Xray 配置校验并输出差异。正式发布时，无接管的设备直接写入生效文件。试运行中的设备须先决定 `commit` 或 `off`。已提交的接管会先授权新旧摘要并备份旧规则至 `.previous`，再替换文件和重启 Xray 核心。**现有代理连接会断开，应用需要重新连接。**

发布验证包括核心服务、主进程拥有的 TCP 和 UDP 监听、接管事务以及设备的本地健康探测。`--check 'COMMAND ARG'` 可追加站点验收，按参数执行。`--seconds` 的默认维护窗口为 120 秒，支持 10 至 180 秒。`--check-timeout` 默认为 120 秒。首次重启及其验证共用发布预算，窗口的三分之一（最多 60 秒）留给回退，因此站点验收的实际时限可能更短。

验收失败会恢复原规则并再次重启核心。原文件缺失时，回退会删除新建的生效文件。失败后保留 pending 供修正和重试。退出码为 1 时检查结果中的 `rolled_back`。若为 `false`，从独立控制台执行 `tproxy off` 并核对普通网络连通性。

## 解释路由

```sh
tproxy route explain api.example.cn
tproxy route explain 192.0.2.8 --pending
tproxy route explain api.example.cn --config DEVICE --source SOURCE --rules RULES
```

命令按完整渲染结果顺序匹配域名或 IPv4。默认读取已安装的配置，离线可指定合成输入。`--pending` 选择规则路径旁的待发布文件。`matched.index` 是从 0 开始的运行时规则序号。`origin` 标出规则文件、源配置或默认出口，分别为 `rules`、`source`、`default`。FakeDNS 地址池等由渲染器生成的普通流量规则显示为 `runtime`。源配置命中时只给出序号和出口。

带入站限制的规则会跳过，带端口等额外条件的规则序号见 `skipped_conditional`。geosite、外部数据和一般 geoip 需要 Xray 数据文件，涉及的规则记入 `uncertain`。`geoip:private` 使用固定的私有 IPv4 网段近似，正则用 Python 近似并标记不确定。解析策略涉及 DNS 时，输出会注明离线解释按目标原值计算。存在更靠前的不确定项时，实际出口应通过站点流量验收确认。
