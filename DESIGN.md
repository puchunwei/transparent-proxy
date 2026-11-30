# 设计

## 组件分层

普通用户可以用 `cli.py render` 离线生成后端 JSON 和 nft 规则文本。v2 设备先由 `core/config.py` 校验并补全默认值。直连后端在内存中生成源配置，Xray 后端读取指定的源文件。`platforms/linux/controller.py` 生成后端配置，`platforms/linux/render_nft.py` 生成与其端口和标记配套的规则。

| 模块 | 职责 |
| --- | --- |
| `core/worker.py` | `System` 预检资源、设置回退定时器、启停服务并核对接管状态。`Capture` 在 `tproxy/runtime.py` 的资源归属检查和清理操作上接入 v2 后端。 |
| `core/state.py` | `Trial` 将授权、设备和接管标识写在同一份记录中，校验本次开机、运行身份及单调时钟截止时间。 |
| `core/supervise.py`、`core/sidecars.py` | 监督循环根据后端监听、本地探测和配置变化决定是否续租。公网探测只作观测。附属线程按配置承担 DNS、出口审计和事件日志任务。 |
| `core/lifecycle.py`、`platforms/linux/guard/` | 维护持久启用意图和设备摘要，为本次启动授权，选择出口锁模式，创建或核对 Docker 显式代理网络。 |
| `core/installation.py`、`core/release.py`、`core/upgrade.py` | 安装器登记并校验受管文件，发布模块取得并检查发行包，升级器负责切换版本、运行验收和回退。 |

## 流量路径

输出链用带超时的活动集合筛选 IPv4 TCP 和 UDP 流量。符合截流条件的数据包被打标后，经策略路由送回回环接口，由 TPROXY 交给 Xray 的透明监听。后端的出站标记和已建立连接的回包识别防止重复截流。常规截流放行本地目标、排除的地址段及 DNS 流量。

启用 v2 主机 DNS 后，单独的规则和租约集合负责向获准解析器发送的 53 端口查询。网关目的地按地址和 TCP 端口逐项匹配。两者都可离线渲染，在线 worker 支持主机 DNS，遇到网关目的地配置会拒绝启动。[配置](CONFIGURATION.md)

## 试运行生命周期

`up` 在操作锁内先做预检，记录开机身份、事务标识和回退截止时间，然后设置并确认独立的到期定时器，才启动截流服务。worker 核对后端监听和活动接管标识，`Trial` 保存验证结果。`commit` 在同一把锁内重查截止时间及接管标识。即使到期任务已经排队，`expire` 也只处理身份和事务匹配、确已到期且仍处于试运行阶段的记录。

截流租约与试运行定时器各管一件事。前者过期后，新流量退出截流范围。后者到期会停止未提交的试运行，按归属记录清理资源。存在冲突时保留记录供核查。启用持久启动还需要当前开机中已提交的试运行，启用时固定设备文件的摘要，后续开机重新校验。[安全](SECURITY.md)

## 五个服务

以下子命令的入口均为 `core/worker.py`。启动顺序由各 unit 的 `After=`、`Before=` 和拉起关系决定。[服务定义](systemd/)

| 服务 | worker 子命令 | 顺序与作用 |
| --- | --- | --- |
| `tproxy-gate` | `gate` | 本地文件系统就绪后先应用与持久意图匹配的出口锁。Docker 的 drop-in 用 `Wants=` 和 `After=` 将 gate 排在 Docker 前，使出口保护先于容器启动。gate 没有 `ExecStop`，出口锁在 unit 停止后继续生效，由 `disable` 或 `off` 调整。 |
| `tproxy-network` | `network` | 排在 Docker 和 gate 之后、后端之前。显式代理模式下创建或校验受管 Docker 网络。 |
| `tproxy-core` | `backend` | 拉起 network，排在网络上线目标、gate 和 network 之后。`PartOf=tproxy.service` 使停止或重启截流服务时一并停止后端。通过授权检查后，将配置由标准输入传给降权运行的后端。 |
| `tproxy` | `run`、`cleanup` | 拉起 core 并排在其后。`run` 验证监听、启动监督并通知就绪，`ExecStopPost` 调用 `cleanup`。使用 `Wants=` 允许在已授权的维护窗口内单独重启后端。 |
| `tproxy-boot` | `bootstrap`、`boot` | 排在网络上线目标、gate、network 和 Docker 之后。`ExecStartPre` 先准备本次运行身份的授权，`boot` 再检查持久意图和设备摘要，通过后由 `Trial.startup()` 发起截流并验证接管。 |

## 跨模块边界

`core/rules.py` 的规则处理不依赖 guard 和升级器。没有规则文件时，有效摘要等于源文件的 SHA-256。

`lifecycle.guard()` 加载 guard 的 `bootstrap` 和 `activation`。出口锁和 Docker 网络分别通过子进程运行 guard 下的 `host_lock.py` 和 `docker_network.py`。独立网关入口与运行时在 `platforms/linux/gateway/`，在线 worker 的 `supported()` 将网关目的地限定为离线渲染。

升级器的 `MANAGER` 固定为 `core/__init__.py`、`core/installation.py`、`core/upgrade.py` 和 `core/release.py`。这四个文件必须能跨版本运行，不能引入新的模块依赖。升级器在子进程中执行 `OPERATIONS`，使用当时安装的库，切换和回退各自调用对应版本的实现。

重构时须保留 `worker.context`、`System`、`Capture`、`safe_file`、`DEVICE`、`supported`，以及 `installation.UNITS`、`verify_install` 和 `state.Trial` 的名称与调用约定。该片段也调用 `lifecycle.enabled()`、`pinned()`、`digest()`、`prepare()` 和 `startup_allowed()`。[升级器](core/upgrade.py)

## 错误输出

CLI 和 worker 用 `tproxy.config.describe()` 将拒绝原因限制为一行、最多 300 个字符。工具定义的 `Error` 和系统 `OSError` 可显示说明、文件路径或命令退出码。`ValueError`、`RuntimeError` 及其子类（如 `InstallationError`）仅在消息是抛出位置的字符串常量时显示正文，运行时拼接的消息只显示类型。Unicode 解码错误和其他异常只显示类型。`tproxy.runtime.execute()` 将失败转成命令名与退出码，省略子进程输出。CLI 用固定参数名解释语法错误。worker 只记录 `COMMANDS` 中的已知子命令，省略事务参数，测试核对该集合与 `run_worker()` 的分派一致。

## 可信属主

`tproxy.config.trusted_owners()` 接受 root 和文件系统根目录 `/` 的实际属主。后者已能替换根目录下的条目。普通主机上两者通常是同一用户。该集合用于公共路径检查中的目录属主判断，`safe_file()` 对受保护的文件本身仍要求 root 属主。

guard 的映射例外范围更窄。`activation.validate_path()` 和 Docker 网络配置加载器只接受零或当前 `/` 的属主作为 `allow_root_owner_uid`，随后由 `manager.trusted_path()` 逐级检查。映射属主只可拥有 `/`，其他路径组件仍须由 root 拥有，符号链接和组或其他用户可写的组件都会被拒绝。v1 控制器的设备路径和维护记录父目录检查同样只在 `/` 使用此例外。
