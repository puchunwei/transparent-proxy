# 配置与部署迁移

公开版渲染器支持旧版设备 JSON 和显式标注版本的 v2 配置。将原始设备文件、后端源配置及渲染对照文件放在受访问控制的运维目录，授予离线渲染器对这些已批准输入的读取权限。

## 核对 v1 渲染结果

将 `TPROXY_V1_RESOLVER` 设为部署租约配置中登记的权威 IPv4 解析器。统一 nft 渲染器要求设备的解析器列表中只有这一个地址。使用固定域名映射或旧版 DNS 处理程序时，还须设置 `TPROXY_V1_SUFFIX`。渲染器以该后缀推导固定映射获准使用的完整域名。统一明文 DNS 模式可以省略后缀。

以普通用户运行比对，把 `V1_DEVICE` 和 `REFERENCE_NFT` 指向项目检出目录之外的已批准文件。

```sh
python3 cli.py render --config "$V1_DEVICE" --format nft --diff "$REFERENCE_NFT"
```

同样使用 `--format backend` 和对应的参考文件逐字节比对后端输出，记录摘要与退出码。发布验证需执行四项私有一致性断言。[测试说明](../TESTING.md)

## 引入 v2

从 `examples/device.v2.minimal.json` 开始。部署需要特定的截流端口、标记或范围时，显式填写对应参数。离线渲染外部源配置时，选用 `backend: xray` 并指定 `source_config`。把 DNS 租约获准使用的解析器单独记录下来，与拟配置的解析器集合核对。

先验证离线输出，再在新虚拟机里用真实 IPv4 流量试运行直连模式。[快速上手](quickstart.md)

## 转换 v1 设备配置

`tproxy migrate-config --from V1_DEVICE` 读取旧版宿主设备配置，输出 v2 草稿和迁移报告。报告为每个旧字段分配一个状态，遇到无法识别的字段也会列出。

| 状态 | 含义 |
| --- | --- |
| `mapped` | 值已复制到报告指明的 v2 字段，公开版运行时会使用该字段 |
| `equivalent` | 公开版运行时已提供同等行为，无须增设 v2 字段 |
| `layout` | 由公开版的安装布局决定。备注列明需手工处理的事项，例如将 Xray 安装在可搜索的路径下 |
| `informational` | 仅作说明，对运行行为没有影响 |
| `deferred` | 公开版尚未实现该能力，缺少的部分列在 `area` 中 |
| `unsupported` | 当前值无法直接用 v2 表示 |
| `unknown` | 未识别的字段。采用草稿前请核对其用途 |

草稿包含运行时支持的后端源配置、`checks.local`、`checks.public` 和 `expect.hostname`。对于旧版统一明文宿主 DNS，草稿还生成模式为 `split` 或 `fake` 的 `dns` 配置，设置 `fallback: direct`，沿用核心不健康时将系统 DNS 请求转交平台解析器的行为。其他旧版 DNS 形式标为 `unsupported`。把旧租约探测的站点专属域名加入部署设备文件的 `dns.lease_probes`。

迁移同时映射主机名排除项、私有 SOCKS 监听器、保留的源入站、期望出口地址和策略维护设置。出口地址通过 `public_probe_url` 审计。已固定为无须原生 UDP 的基线标为 `equivalent`。旧版 `policy_update_file` 指向原部署，因此草稿改用 `/etc/transparent-proxy/policy-update.json`。出口锁的 `settings.json` 需要手动迁移，将部署正在使用的 `host_lock` 段复制到 `/etc/transparent-proxy/settings.json`。公开版 `tproxy-gate` 使用同一张出口锁表，可在一个事务内接管旧锁。安装器发现旧 gate 单元或其 Docker drop-in 时会拒绝安装。如果仍有字段为 `deferred`，请继续运行旧部署，直到所需能力可用。

默认只向标准输出写入结果。`--write NEW_FILE` 创建权限为 `0600` 的新文件，目标已存在时会拒绝覆盖。实际部署的草稿和报告与本站记录一起保存在项目检出目录外。

## 安装边界

| 资源 | 旧版安装器（`install.py`） | 公开版安装器（`install.sh`） |
| --- | --- | --- |
| 命令入口 | `/usr/local/bin/transparent-proxy` | `/usr/local/bin/tproxy` |
| 配置 | 默认为 `/etc/transparent-proxy/config.json`，可在安装时指定 | `/etc/transparent-proxy/device.json`，执行 `tproxy init` 时按需创建 |
| 运行单元 | `transparent-proxy.service`、`transparent-proxy-xray.service`、`transparent-proxy-observe.service` | `tproxy.service` 和 `tproxy-core.service`。执行 `tproxy observe` 可查看实时快照 |
| 出口锁 | 站点部署的 gate | `tproxy-gate.service` 读取由 `tproxy init --gate` 创建的 `/etc/transparent-proxy/settings.json`。如果 `proxy_ips` 为空，会拒绝激活 |
| 启动授权 | 站点部署的 bootstrap | `tproxy-boot.service` 的启动前步骤读取 `/etc/transparent-proxy/lifecycle.json`，并管理 `/etc/transparent-proxy/activation.json` |
| 安装清单 | `/usr/local/lib/transparent-proxy/installation.json` | `/var/lib/transparent-proxy/install-manifest.json` |
| 库目录 | `/usr/local/lib/transparent-proxy` | `/usr/local/lib/transparent-proxy` |

保留的 Python 安装器记录了早期布局。新部署使用 shell 安装器。预检发现冲突的旧服务、其他安装器留下的清单或已占用且不受管理的目标路径时会拒绝安装。即使已停止所有旧服务，共用库目录仍可能阻止安装。各安装器只管理自身清单登记的文件。请将旧配置、代码、单元和清单一起保存，以备恢复。

切换需由操作者在干净的目标环境中执行。公开版使用独立清单，保留旧配置、旧单元和旧清单。`tproxy init` 仅按要求创建设备文件。请将可信的 Xray 可执行文件放在工作进程的搜索路径中（`/usr/local/bin`、`/usr/bin`、`/usr/sbin`）。早期公开版的软件包包含七个防护脚本、十一个单元和用于约束 Docker 启动顺序的 drop-in。网关和后端二进制文件需要分别提供。更早的三单元预发布清单登记的文件集合不同，安装器会拒绝使用。

`tproxy init --gate` 初始创建的上游列表为空，端口为零。启动出口锁前先配置已核实的上游。gate 与 Docker 同时被调度时，gate 先执行一次。仅有启动顺序约束时，即使 gate 失败，Docker 仍可启动。需要硬依赖的站点应为 Docker 提供含 `Requires=tproxy-gate.service` 的 drop-in。已有公开版安装时，`tproxy init --gate` 会向安装清单登记 `settings.json`。添加上游后文件会偏离登记时的标识，普通卸载会保留它，`tproxy uninstall --purge` 也会拒绝删除，等待操作者核对。在安装之前运行 `init --gate` 创建的设备与出口锁文件不会登记，随后安装时也不会接管，清除操作会保留这些文件。

启动授权单独记录跨重启的启用意向。刚运行 `tproxy init --gate` 时，`prepare` 会报告 `bootstrap: denied`，内部原因为 `lifecycle-missing`。在这一历史布局中，其他单元和命令尚未使用该结果，授权失败也不会阻止 `tproxy up` 或截流服务。操作者在目标系统上运行 `/usr/bin/python3 -B /usr/local/lib/transparent-proxy/platforms/linux/guard/bootstrap.py set-enabled --enabled true` 登记启用意向。

## 回退与卸载

1. 在试运行虚拟机中运行 `tproxy off`，停止公开版运行时，清理已确认归属的截流表、规则和路由。通过控制台核对连通性，与试运行前的基线比较。
2. 运行 `tproxy uninstall --dry-run` 预览。普通卸载删除登记的程序和单元，保留已登记的设备配置。需要一并清除设备配置时，在安装仍存在的情况下运行 `tproxy uninstall --purge`。只有本次安装登记且标识仍一致的配置可以被清除，内容已修改的文件需由操作者核对。
3. 需要重新运行旧部署时，按照其运维手册恢复已验证的原安装与配置，再启动旧服务并验证其路由和健康状态。公开版回退和卸载只处理公开版自身资源。

## 旧版标识符

以下 v1 标识符与已有内核资源、单元名称和归属记录对应。重命名要通过单独版本的迁移进行。下表列出源文件或合成测试数据中的确切用途。清理前也会验证资源归属。当前 v1 渲染结果的逐字节验证需要四项私有一致性检查。

| 源文件 | 标识符 | 用途 |
| --- | --- | --- |
| `platforms/linux/controller.py` | `atlas_transparent` | 旧版宿主截流表，和本次开机、命名空间及所有者令牌绑定。 |
| `platforms/linux/render_nft.py` | `atlas_unified_dns` | v1 渲染器输出的旧版统一 DNS 表名。 |
| `platforms/linux/guard/host_lock.py` | `ai_egress_lock` | 宿主防火墙渲染器和归属检查使用的目标表。 |
| `platforms/linux/guard/host_lock.py` | `owner_ai_egress_lock` | 用于区分本机出口锁与其他来源表的归属链。 |
| `platforms/linux/guard/host_lock.py` | `ai-egress-lock:v1` | 与标记链一起写入表中的版本说明。 |
| `platforms/linux/guard/manager.py` | `ai_egress_lock` | 准许命名空间工作进程运行前检查的宿主表。 |
| `platforms/linux/guard/manager.py` | `owner_ai_egress_lock` | 管理器确认资源归属时要求存在的链。 |
| `platforms/linux/guard/manager.py` | `ai-egress-lock:v1` | nft 清单含注释时识别的归属说明。 |
| `platforms/linux/guard/recovery.py` | `atlas_transparent` | 旧截流部署预检及清理后复核所检查的表。 |
| `platforms/linux/guard/recovery.py` | `ai_egress_lock` | 保留或移除宿主锁前核对的防火墙表。 |
| `platforms/linux/guard/recovery.py` | `owner_ai_egress_lock` | 移除宿主锁前验证的标记链。 |
| `platforms/linux/guard/recovery.py` | `ai-egress-lock:v1` | 与链、表名和地址族一起校验的注释。 |
| `platforms/linux/guard/recovery.py` | `ai-egress-manager.service` | 清理前须确认旧命名空间管理器已停止。 |
| `platforms/linux/guard/recovery.py` | `ai-egress-lock.service` | 根据受保护锁的保留策略处理的旧防火墙单元。 |
| `core/observe/events.py` | `ai_egress_lock` | 观测器读取该表的具名计数器。 |
| `core/observe/test_events.py` | `ai_egress_lock` | 观测器的合成测试将追踪事件归因于旧防火墙。 |
| `platforms/linux/guard/test_manager.py` | `ai_egress_lock` | 测试工作进程准入时使用的合成表清单。 |
| `platforms/linux/guard/test_manager.py` | `owner_ai_egress_lock` | 准入测试使用的合成归属链标识。 |
| `platforms/linux/guard/test_manager.py` | `ai-egress-lock:v1` | 准入测试使用的合成表标识注释。 |
| `platforms/linux/guard/test_recovery.py` | `atlas_transparent` | 测试旧截流清理时使用的合成归属标识。 |
| `platforms/linux/guard/test_recovery.py` | `ai_egress_lock` | 精确清理宿主资源时使用的合成清单。 |
| `platforms/linux/guard/test_recovery.py` | `owner_ai_egress_lock` | 测试接受或拒绝归属时使用的合成标记。 |
| `platforms/linux/guard/test_recovery.py` | `ai-egress-lock:v1` | 精确核对目标表时使用的合成归属注释。 |
| `platforms/linux/guard/test_recovery.py` | `ai-egress-manager.service` | 拆除测试中用于验证管理器已停止的单元。 |
| `platforms/linux/guard/test_protected_recovery.py` | `ai_egress_lock` | 受保护恢复场景使用的合成防火墙表。 |
| `platforms/linux/guard/test_protected_recovery.py` | `ai-egress-lock.service` | 测试受保护模式时应保留的单元。 |
| `platforms/linux/guard/test_protected_recovery.py` | `ai-egress-manager.service` | 验证恢复流程会等待管理器停止的合成单元。 |
