# 测试

在仓库根目录运行公开测试套件。

```sh
./run-tests.sh
```

默认共执行 **508 项测试**，包括 256 项基础及适配器测试、27 项兼容性测试和 225 项公开发布检查。跨版本回退测试使用本地 Git 标签 `v0.4.0`。前五个套件分别覆盖基础功能（30 项）、出口锁（146 项）、主机（57 项）、观测（11 项）和网关（12 项）。七个套件各自使用合成输入并报告数量。出现跳过用例或数量与预期不符时，脚本报错退出。临时目录默认为 `${XDG_CACHE_HOME:-$HOME/.cache}/tproxy-test-artifacts`。脚本只以 0700 创建缺失的目录，不修改已有目录的权限：已有目录须为私有（组和其他用户无任何权限），所有上级目录都必须禁止组和其他用户写入。默认位置不符合要求时，用 `TPROXY_TEST_ARTIFACTS` 指定满足这些条件的专用目录。

## 发布前私有词表检查

将站点专用名称和地址逐行写在仓库外的私有文件中，权限设为 0600。公开发布检查使用通用匹配规则和经过审核的地址允许列表。发布前，将 `PRIVATE_WORDLIST` 设为上述私有文件路径，运行整个套件。

```sh
TPROXY_REVIEW_FORBIDDEN="$(cat "$PRIVATE_WORDLIST")" ./run-tests.sh
```

## v1 私有配置一致性

运维人员使用 `TPROXY_PARITY_DEVICE` 和 `TPROXY_PARITY_GOLDEN` 分别指定仓库外受保护的设备文件和预期结果。v1 设备文件指向运维人员管理的后端源配置。另行提供 `TPROXY_V1_RESOLVER`。使用固定域名配置的模式还需要 `TPROXY_V1_SUFFIX`。请在可以读取已授权输入的普通用户终端中运行。

```sh
./run-tests.sh --parity
```

验收标准为 **498 + 4 OK**，跳过数为零。缺少输入、断言被跳过或摘要发生变化都会导致失败。这组检查在获授权的私有环境中执行，公共 CI 使用合成示例。安装测试使用临时安装前缀。systemd 的启动顺序、定时器实际触发和网络恢复应在虚拟机中试运行验证。[兼容性记录](docs/compatibility.md)

## 真实内核截流检查

`tests/integration_v2_capture.py` 在临时命名空间中应用与 `tproxy up` 相同的 nft 规则、策略路由和 Xray 直连后端。普通用户可按以下方式运行。权限限制在新建的用户命名空间内。

```sh
unshare --user --map-root-user --net --mount \
  python3 -I -B tests/integration_v2_capture.py \
  --host-netns "$(readlink /proc/self/ns/net)" --host-mntns "$(readlink /proc/self/ns/mnt)" \
  --xray /path/to/xray --assets /path/to/xray/assets
```

脚本会拒绝在宿主机的网络命名空间、挂载命名空间或非空的测试命名空间中启动。它分别使用默认标识和一组自定义标识，验证 TCP 和 UDP 截流、UDP 回包的源地址与原目标一致、私有目标继续直连、租约过期与续租，以及清理后的资源状态。指定 `--assets`（含 `geoip.dat` 的 Xray 数据目录）后，还会实测主机分流 DNS 的两种回退模式，覆盖租约探测、系统 DNS 查询转交核心、本地域名应答、租约缺失时的行为和 DNS 表清理。成功时最后输出 `{"result": "pass"}`。测试依赖支持 nftables TPROXY 和非特权用户命名空间的内核，耗时约一分钟。

低权限核心需要第二个用户 ID，普通用户创建的命名空间无法完成所需的映射。`sudo python3 -I -B tests/integration_v2_capture.py ... --launch-mapped` 使用 root 创建用户命名空间，把其中的 ID 0 至 65535 映射到主机 ID 100000 至 165535。若主机账号已占用此范围则拒绝执行，映射成功后在命名空间中运行测试。这种方式还会验证以下行为。

- 核心以 `capture.exclude_uid` 和 `exclude_gid` 运行，只持有配置要求的三项能力。
- FakeDNS 返回池内地址。连接该地址时，核心经豁免的解析路径还原域名并到达对应服务。
- 排除列表中的主机名保持直连。普通套接字复用核心源端口后仍经核心处理，使用同一端口的源 NAT 容器也能收到应答。
- Xray 后端经 SOCKS 代理出站，保留的 SOCKS 入站同样使用该代理。

请对照运行前后宿主机的策略规则、路由、网络接口和 nft 表。
