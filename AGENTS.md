# AGENTS.md

本文档记录 `pudns` 的项目背景、开发经历、架构设计、实现约束和编码规范。修改代码、配置或发布流程前请先阅读本文件。

## 1. 项目概览

`pudns` 是一个不依赖插件、功能内置的 Go DNS 转发服务器，主要解决：

- 按域名列表分流：国内域名走国内 DNS，其余走海外 DNS；
- 纯 UDP 上游的防污染（用户态协议过滤与内核 BPF/iptables 两种模式）；
- RFC 2308 负缓存、BIND/neatdns 风格的正缓存 TTL 策略；
- 多上游顺序故障切换、多 UDP 监听地址；
- 无外部文件即可运行：默认配置和三个中国域名列表通过 `embed` 编译进二进制；
- 单点调试：`-test <domain>` 走真实 UDP 服务器请求链路并打印 DNS 报文；
- GitHub Actions 每日更新域名列表，并以最新版本 tag 加北京时间日期发布 Release。

基本信息：

- Module：`github.com/elnx/pudns`
- Go：`go 1.27.0`（开发环境 Go 1.27.1）
- 主命令：`./cmd/pudns`，二进制名 `pudns`
- 远程仓库：`git@github.com:elnx/pudns.git`，默认分支 `main`
- 默认配置：`conf/default.hcl`（内嵌）
- 默认监听：`[::]:53`（需要 root 或 `CAP_NET_BIND_SERVICE`）

致谢：

- [Xuanwo/atomdns](https://github.com/Xuanwo/atomdns)：pudns 最初的代码基础；
- [ustclug/neatdns](https://github.com/ustclug/neatdns)：域名分流、BIND 缓存参数和防污染 BPF/iptables 规则的参考；
- [felixonmars/dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list)：默认域名列表来源。

## 2. 开发经历与关键决策

按时间顺序，主要经历了以下阶段。

### 2.1 从 atomdns 迁移到 pudns

- 原项目基于 `Xuanwo/atomdns`，布局包含顶层 `config/`、`match/`、`server/`、`upstream/` 和 `pkg/request/`。
- 按 Go 官方 server project 布局建议，将全部实现移入 `internal/`，移除 `pkg/`，只保留 `cmd/pudns` 作为入口；根包只保留 `embed.go` 用于内嵌资源。
- 项目、模块、命令、systemd 文件和文档统一重命名为 `pudns`，模块路径为 `github.com/elnx/pudns`。
- Go 升级到 1.27.0，升级了 `hcl/v2`、`miekg/dns` 等依赖；删除旧的 `go-cache` 依赖，缓存改为自研。
- 建立新的孤儿分支 `main` 作为全新发布线；旧的 `master` 只保留在本地历史中，不推送。
- 移除了原来无意义的 `bogus-nxdomain.china.raw.txt` 配置：该文件是劫持 IP 列表而非域名列表，原 `in_domain_list` 匹配它是 no-op，且 neatdns 也不使用它。

### 2.2 防污染方案

- neatdns 采用 `BIND9 + iptables/BPF`：在内核对来自上游 53 端口的可疑 UDP 应答做特征过滤，并丢弃伪造 TCP RST。
- pudns 提供两种模式：
  - `filter = "kernel"`：与 neatdns 的 BPF 效果对齐，但**不自带规则安装**，要求机器预先部署 README 中的 neatdns 同款 iptables/BPF 命令；Go 侧发送 `CD=1 + EDNS0 DO=1` 的 BIND9 形状查询并清理响应。
  - `filter = "user"`：纯 Go 用户态协议过滤。向上游发送 `CD=1`、EDNS0 `DO=1` 的查询，只接受回显 `CD=1`、带 OPT、ID/Question/opcode 均匹配的响应；请求原始 `dns.Msg` 不能被修改，返回前需 `sanitizeFilteredResponse` 清理 OPT/CD 探测痕迹。
- 早期实现过基于 DNS 载荷特征的启发式过滤，后来按参考分支改为 `CD/EDNS` 用户态过滤；旧的 `anti_pollution` 配置项已移除，只保留 `filter`。
- 用户态过滤能看到 DNS 载荷，但看不到 IP 头的 IP ID/DF，也不能阻止内核处理伪造的 TCP RST；需要严格等价 neatdns 时必须使用 `filter = "kernel"` 并部署 iptables 规则。
- 曾修复 DoT 的 `tls_server_name` 没有写入 `tls.Config.ServerName` 的 bug；DoT 校验必须以证书域名为准（例如 `1.1.1.1:853` 需要 `tls_server_name = "cloudflare-dns.com"`）。

### 2.3 缓存与性能优化

- 先按 pprof 和 benchmark 找热点，主要瓶颈是每查询日志格式化、域名匹配的字符串分配、缓存命中时重复 Pack 和共享 `*dns.Msg` 并发竞态。
- 缓存与性能优化：
  - typed cache key（`request.Key`），缓存保存打包后的 wire bytes；写入时扫描出 QTYPE 和 TTL 字段偏移（紧凑 `[]uint16`），命中时用 `sync.Pool` 缓冲复制、原地改 ID/TTL，避免 `Msg.Copy` 和重复 `Pack`；缓存命中路径目标保持 0 alloc（常规 <=4096 字节报文）。
  - `responseCache` 按 `Name+Qclass` 分片（最多 256 shard，每个 shard 独立 `RWMutex`、map、侵入式双链表、预算与清理）；正缓存与 NXDOMAIN 在同一 shard 内通过 `lookup(key, now)` 一次加锁查找。
  - 淘汰使用 CLOCK/second-chance 近似 LRU（命中只原子置 accessed 位，避免写锁），不是严格 LRU；`max_size` 使用校准后的近似占用（含 wire、name、offset、结构体/map 开销），每个 shard 平分预算，负载倾斜时可能提前淘汰。
  - 时间字段使用 Unix 秒保持紧凑；每请求只在 `Server.ServeDNS` 取一次 `now` 并传给 lookup/set/write，过期清理由后台 janitor 按 shard 执行。
  - 转发响应打包时启用 DNS 名称压缩（`m.Compress = true`），可缓存 wire 只保存精确长度副本；缓存满时按 shard 做 CLOCK 淘汰，`janitor` 每分钟清理过期项（`cleanup_interval <= 0` 测试中禁用）。
- 域名列表匹配改为按 `.` 位置切后缀查 map，零分配；移除闭包调用。
- 所有热路径日志必须用 `logging.Enabled(level)` 守卫，默认 `info` 不应产生日志格式化和反射开销。
- 之后按 neatdns/BIND 语义补全缓存策略：
  - 默认 `max_ttl = 1h`、`max_ncache_ttl = 60s`、`max_size = 1024m`；
  - 正缓存取所有非 OPT RR 的最小 TTL，并受 `max_ttl` 限制；
  - 负缓存遵循 RFC 2308，只缓存带 Authority SOA 的 NXDOMAIN/NODATA，TTL 为 `min(SOA TTL, SOA MINIMUM, 其他 RR 最小 TTL, max_ncache_ttl)`；无 SOA 或 TTL 为 0 不缓存；
  - NXDOMAIN 按 `(name, class)` 缓存，覆盖任意 QTYPE；NODATA 按 `(name, qtype, class)` 缓存；
  - 返回给客户端的 TTL 必须按 `max_ttl` 封顶，并在缓存命中时按已过秒数递减。

### 2.4 可靠性与 CLI

- UDP 明文上游可能偶发超时，增加超时重试；多地址上游按配置顺序故障切换，超时、传输错误、`SERVFAIL`、`REFUSED` 都会尝试下一地址。
- 上游 UDP/TCP/DoT 连接通过有界空闲连接池复用（每地址最多 16 个空闲连接），DoT 配置 `ClientSessionCache`；超时/错误/被对冲取消的连接立即关闭，不归还池。
- 上游可配置 `timeout`（默认 2s，也接受纯秒数字符串）和可选 `hedge_delay`（默认关闭）；健康地址保持配置顺序，连续失败达到阈值后短暂降级到健康地址之后，冷却后恢复。
- `hedge_delay > 0` 且多地址时，若首个地址在延迟内未返回则并发启动下一地址，首个有效非 failover 响应获胜；被取消的尝试会关闭连接并等待退出，注意会放大上游查询量。
- `filter = "user"` 使用浅拷贝构造带 CD/EDNS0 的查询，接收包缓冲池化并在 `Unpack` 完成后归还；保持丢弃原因、计数与原始请求不被修改。
- `listen` 支持单个地址或地址列表，默认 `[::]:53`；每个地址一个 UDP listener，任一 listener 启动失败则关闭所有已启动 listener。
- 日志库统一使用标准库 `log/slog`（不是第三方日志库，也不是旧 `log`）。
- CLI 参数：
  - `-config <path>`：可选，不传时使用内嵌 `conf/default.hcl`；显式传入时读取外部文件；
  - `-v` / `-vv`：命令行覆盖 HCL `log_level`；`-v` -> debug，`-vv` 及以上 -> trace；
  - `-test <domain>`：必须启动真实临时 UDP listener，把查询送入正常 `Server`/`ServeDNS` 路径，不能直接调用内部函数绕过链路；目前固定查询 A 记录，打印 DNS 报文，失败返回非零退出码。
- 日志：`error`、`warn`、`info`、`debug`、`trace`；trace 使用 `slog.Level(-8)`。配置解析后再设置最终日志级别，因此 `log_level = "error"` 时启动日志也会被抑制。

### 2.5 打包、内嵌与发布

- `make build` 输出 `bin/pudns`；`make dist` 交叉构建 6 个产物：
  - `pudns-linux-x64` / `pudns-linux-arm64`
  - `pudns-darwin-x64` / `pudns-darwin-arm64`
  - `pudns-windows-x64.exe` / `pudns-windows-arm64.exe`
- `VERSION` 通过 `git describe` 获取，并注入 `main.version`。
- 默认配置和三个列表通过根包 `embed.go` 内嵌；`conf/default.hcl` 中使用 `embedded:conf/...` 前缀，`internal/match` 据此从 `pudns.DefaultAssets` 打开文件。新克隆仓库若没有三个 `.raw.txt` 无法编译，因此它们必须保持 tracked。
- `make conf` 从 `felixonmars/dnsmasq-china-list` 的 `master` 生成并复制三个列表：
  - `accelerated-domains.china.raw.txt`
  - `apple.china.raw.txt`
  - `google.china.raw.txt`
- 注意：`google.china.raw.txt` 是 Google 域名加速名单，不是“国内站点/无污染”保证；neatdns 默认只用 accelerated 和 apple 两个列表，所以使用 google 列表后 pudns 行为有意与 neatdns 存在差异。
- 列表在启动时读入内存；更新列表后需要重新编译/重启/重新部署，每日 CI 会自动重建内嵌列表。
- GitHub Actions（`.github/workflows/daily-release.yml`）：
  - 北京时间每天 00:00 执行（UTC `0 16 * * *`），也支持 `workflow_dispatch` 和 push 到 `main`（workflow 用 `GITHUB_TOKEN` 推送不会再次触发）；
  - 拉取并校验三个列表：定时/手动触发时列表无变化则跳过；push 到 `main` 时无论列表是否变化都强制重新构建并刷新当日 Release（列表无变化时不创建空提交）；
  - 需要发布时运行 `go vet`/`go test -race`，`make -j dist VERSION=<tag>`；
  - 取最新版本 tag（形如 `v1.2.0`，排除带日期后缀的每日 tag），加上北京时间日期生成 tag 和 Release，例如 `v1.2.0-20261219`，上传 6 个二进制并删除旧 Release/tag；
  - 提交和推送前必须 `fetch + rebase`，并带重试：开发过程中曾因为 workflow 运行期间人工推送 README 导致 `HEAD -> main (fetch first)` 非快进失败；不要删掉这个同步逻辑；
  - 版本 tag 可能被同一天重跑覆盖（`git tag -f`），这是预期行为。

## 3. 仓库结构

```text
.
├── cmd/pudns/
│   ├── main.go          # 参数解析、配置加载、slog 初始化、多 UDP listener 启动
│   ├── test.go          # -test 单域名查询：真实临时 UDP listener + 正常请求链路
│   └── main_test.go     # 日志级别优先级、内嵌默认配置加载测试
├── embed.go             # //go:embed conf/default.hcl 与三个域名列表
├── conf/
│   ├── default.hcl
│   ├── accelerated-domains.china.raw.txt
│   ├── apple.china.raw.txt
│   └── google.china.raw.txt
├── internal/
│   ├── config/          # HCL 解析、cache 配置、listen/upstream 校验
│   ├── hclutil/         # HCL string-or-list 解码
│   ├── logging/         # slog 级别、verbosity 映射、Enabled 守卫
│   ├── match/           # Match 接口、in_domain_list 后缀匹配、内嵌资源读取
│   ├── request/         # Request 与缓存 Key
│   ├── server/          # ServeDNS 主流程、RFC 2308 缓存、wire 缓存、benchmark
│   └── upstream/        # udp/tcp/dot 客户端、故障切换、filter 与丢包计数
├── deployment/systemd/  # systemd 单元、sysusers、tmpfiles
├── .github/workflows/daily-release.yml
├── Makefile
├── README.md
└── CHANGELOG.md
```

约束：

- 除根包 `embed.go` 外，不要再把实现代码放到根目录或新建 `pkg/`；服务实现全部放 `internal/`。
- 新增内嵌文件必须更新 `embed.go` 的 `//go:embed` 指令，并确保文件被 Git 跟踪。
- `conf/default.hcl` 是运行时默认配置，修改它需要同步检查 `cmd/pudns/main_test.go` 的默认监听断言和 README。

## 4. 请求处理流程

```text
dns.Server (UDP, 一个或多个 listen 地址)
  └─ Server.ServeDNS
       ├─ debug 标志（New 时捕获）、now 取一次、request.KeyOf
       ├─ cache.lookup（分片内一次加锁查正缓存 + NXDOMAIN）
       │    └─ 命中: writeCachedResponse（池化缓冲、改 ID、必要时改 QTYPE、递减 TTL）
       ├─ miss -> inflight singleflight（按 key + 查询标志合并，leader 回源，waiter 复用不可变 wire 并改 ID）
       ├─ 按预绑定/配置顺序匹配 match；首个命中规则对应 upstream；否则 default
       ├─ upstream.ServeDNS
       │    ├─ 连接池租借复用；健康地址保持顺序，失败地址短暂降级
       │    ├─ 可选 hedge_delay 延迟并发对冲
       │    ├─ filter=none/kernel: dns.Client.ExchangeWithConn
       │    └─ filter=user: 池化连接 + exchangeWithFilter 循环收包，丢弃可疑包
       ├─ 错误 -> 构造 SERVFAIL 响应
       ├─ compress + PackBuffer（池化 scratch）-> 复制精确长度 owned wire
       ├─ classifyForCache：校验/cap TTL、决定正/负缓存 key 与 TTL
       ├─ w.Write(packed)；成功后写缓存
       └─ 发布 singleflight 结果（不可变 wire）
```

关键点：

- `Server` 的 map 字段名存在历史拼写 `upsrteams`，不要依赖该字段名做外部接口；保持行为优先。
- `Server.ServeDNS` 是并发调用的；共享的 upstream client、cache、dropCounter、inflight 必须并发安全。不要修改共享 `*dns.Msg`；需要修改查询时使用 `filteredQueryCopy` 或独立副本。
- 规则匹配按 `cfg.Matches` 顺序，首个命中即停止；没有命中时使用 `rules["default"]`。`Server.New` 预绑定 matcher→upstream；直接构造 `Server` 字面量的测试走 legacy matchers/rules 回退路径。
- 上游返回 `SERVFAIL`/`REFUSED` 或传输错误时继续故障切换；所有地址都失败时，若有最后一次响应（`SERVFAIL`/`REFUSED`）则返回它，否则返回错误，由 server 转为 `SERVFAIL`。
- `max_size` 是近似字节统计 + 分片 CLOCK/second-chance 近似 LRU，不是严格全局 LRU；过期清理由后台 janitor 按 shard 每分钟执行。

## 5. 关键子系统约束

### 5.1 CLI 与配置

- 参数：
  - `-config <path>`：省略时读取内嵌 `conf/default.hcl`；
  - `-test <domain>`：真实 UDP 请求链路，只能查 A 记录；
  - `-v`、`-vv`（以及聚合写法如 `-vvv`）：CLI 优先级高于 HCL `log_level`；
  - 多余位置参数退出码 2；配置加载/解析/启动错误退出码 1。
- HCL 顶层字段：
  - `listen`：字符串或字符串列表，默认 `[::]:53`；
  - `log_level`：`error|warn|warning|info|debug|trace`，默认 `info`；
  - `cache` block：可选，字段默认值与 neatdns/BIND 一致；
  - `upstream` block：`type` 支持 `udp`、`tcp`、`dot`（**尚无 DoH**）；`addr` 接受字符串或列表，`addrs` 为列表别名；`tls_server_name` 仅 DoT 使用；`filter` 可选 `""`、`kernel`、`user`；`timeout` 可选（默认 2s）；`hedge_delay` 可选（默认 0，关闭延迟对冲）；
  - `match` block：目前只有 `in_domain_list`，`path` 支持普通路径和 `embedded:conf/...`；
  - `rules`：match/upstream 名称映射，必须包含 `default` 才能处理未命中规则的查询。
- 配置校验尽量在 `config.Parse`、`upstream.New`、`match.New` 等启动阶段完成，不要等到第一次请求才发现非法值。

### 5.2 域名匹配

- 列表文件每行一个域名，启动时逐行 `dns.Fqdn` 放入 map；查询名使用小写，后缀按 `.` 边界匹配。
- 列表只启动时加载一次；不要假设运行中会自动重读文件。
- 不要把 IP 列表（例如旧的 `bogus-nxdomain.china.raw.txt`）配置成 `in_domain_list`；它不会产生正确效果。

### 5.3 Upstream、故障切换与防污染

- `upstream.Upstream` 接口：`ServeDNS(*request.Request) (*dns.Msg, error)` 与 `Name() string`。
- `upstream.New` 必须校验 `filter`；非法 filter 在启动时返回错误。
- 故障切换尝试次数：`max(defaultAttempts=2, len(addrs))`；单地址会重试一次，多地址至少每个地址尝试一次。
- `filter = "user"` 的实现细节：
  1. 查询必须通过 `filteredQueryCopy` 做浅拷贝（只读共享 Question/Answer/Ns，Extra 置空）后 `prepareFilteredQuery`：`CD=1`，设置 EDNS0 OPT + `DO=1`；原始请求及 Extra backing 不可被修改；
  2. 从连接池租借/新建 `dns.Conn`，用 `WriteMsg` + 池化缓冲读取循环，而不是直接 `dns.Client.Exchange`；
  3. 只接受同时满足：ID 匹配、`Response=true`、`Opcode=Query`、Question 一致、`CheckingDisabled=true`、`IsEdns0() != nil` 的响应；
  4. 短包/unpack 错误记 `malformed_packet` 后继续读；网络错误/读超时返回；
  5. 每个丢弃原因必须通过 `dropCounter` 记录，并在 debug 日志输出 `reason`、`total`、`reason_total`；
  6. 返回前调用 `sanitizeFilteredResponse`：恢复客户端原始 `CD`，客户端没有 EDNS 时移除上游 OPT；
  7. 不要用 `len(Extra) > 0` 代替 OPT 校验；池化读缓冲必须在 `Unpack` 完成后归还。
- 丢弃原因常量：`malformed_packet`、`id_mismatch`、`invalid_response`、`question_mismatch`、`cd_not_echoed`、`missing_edns`。
- `filter = "kernel"` 只负责发送 BIND9 形状查询并依赖外部 iptables/BPF 规则；README 的 kernel 章节有完整 iptables 命令，不能假设 pudns 自动安装规则。
- 当前网络环境曾观察到：`8.8.8.8`/`8.8.4.4` UDP 可用；`1.1.1.1`/`1.0.0.1` 及 IPv6 Cloudflare UDP 53 可用，但 DoT/DoH 不稳定或不通；DoH 尚未实现。网络相关测试必须保持 opt-in（`PUDNS_NETWORK_TEST=1`），不要让默认单测依赖公网。

### 5.4 缓存

- 默认值：`max_ttl=1h`、`max_ncache_ttl=60s`、`max_size=1024m`；`max_ttl=0s`/`max_ncache_ttl=0s` 可关闭对应缓存。
- 正缓存：NOERROR 且有 Answer，TTL 取 Answer/Ns/Extra 中非 OPT RR 的最小 TTL，受 `max_ttl` 限制；返回 TTL 也要 cap。
- 负缓存（RFC 2308）：NXDOMAIN / NODATA 必须带 Authority SOA；TTL 取 `min(SOA TTL, SOA MINIMUM, 其他 RR 最小 TTL, max_ncache_ttl)`；无 SOA 不缓存。
- NXDOMAIN key 使用 `Key.AsNXDomain()`，同 name/class 跨 QTYPE 命中，命中时改写响应 Question QTYPE；NODATA 使用原始 `(name,qtype,qclass)` key。
- 缓存核心优化不能回退：
  - 缓存存 `[]byte` wire，不存可变的 `*dns.Msg`；
  - `responseCache` 分片独立加锁，`lookup` 合并正缓存/NXDOMAIN 查找；每请求只取一次 `now`；
  - `cacheEntry` 使用侵入式链表、紧凑时间/offset/size 字段，不再引入 `container/list`；
  - `writeCachedResponse` 必须走池化缓冲、复制 wire、改 ID、按需改 QTYPE、递减 TTL；
  - 保持缓存命中路径低分配/零分配（参见 `internal/server/bench_test.go` 与 `cache_perf_test.go`）；
  - 响应打包 `m.Compress = true` 并通过池化 scratch + 精确长度 copy；缓存和 singleflight 只共享不可变 wire bytes，waiter 写响应时复制到池化缓冲并只改 ID；
  - singleflight key 必须包含响应相关查询标志（opcode/RD/CD/AD/EDNS 存在性/DO/UDP size/version），等待者永远不能共享可变 `*dns.Msg`；leader 的 panic/pack 失败/写失败路径必须释放 waiter 并清理 map。
- 修改缓存逻辑后运行 `go test -race ./...` 和 `make bench`，重点看 `ServeDNSCacheHit`、`ServeDNSCacheHitParallel`、`ServeDNSCacheHitSharded*`。

### 5.5 内嵌资源与列表

- `embed.go` 的 `DefaultAssets` 是编译期内嵌资源；`DefaultConfig()` 读取 `conf/default.hcl`。
- `conf/default.hcl` 中三个列表路径是 `embedded:conf/...`；不要把路径改回相对工作目录，否则“无参运行”会失效。
- 三个列表文件是发布内容的一部分，必须保持 tracked；`make conf` 会覆盖它们。
- `google.china.raw.txt` 是加速名单，不等同于“未被污染/国内站点”；保留它是对 neatdns 默认列表的有意扩展。

## 6. 构建、测试与基准命令

```bash
make build          # 构建 bin/pudns
make dist           # 顺序构建 6 个跨平台产物
make -j dist        # 并行构建（CI 使用）
make test           # go test -race ./...
make vet            # go vet ./...
make fmt            # gofmt
make bench          # 本地 benchmark（不访问公网）
make conf           # 拉取最新三个 china.raw.txt 到 conf/
make net-test       # 需要 PUDNS_NETWORK_TEST=1，访问 8.8.8.8
make net-bench      # 需要 PUDNS_NETWORK_TEST=1，访问 8.8.8.8
```

验证要求：

- 修改 Go 代码后至少运行 `gofmt`、`go vet ./...`、`go test -race ./...`；改动热路径或缓存时再跑 `make bench`。
- 默认测试不能访问公网；网络测试通过 `PUDNS_NETWORK_TEST=1` opt-in，覆盖在 `internal/upstream/network_test.go`。
- 修改 `cmd/pudns`、配置解析、过滤、缓存、故障切换时补对应单测；当前已有测试位于各 `internal/<pkg>/*_test.go`。
- 新增 benchmark 使用 Go 1.27 支持的 `for b.Loop()`；不要在 benchmark 中混入启动/清理逻辑。
- 提交前检查 `git diff --check`，确认没有把 `bin/`、`dist/` 或临时测试文件带入提交。

## 7. 编码规范

- 使用标准库优先；当前核心依赖是 `github.com/hashicorp/hcl/v2`、`github.com/zclconf/go-cty`、`github.com/miekg/dns`，不要无必要引入新依赖或日志/缓存框架。
- 文件名、包名使用小写短横线风格；实现放 `internal/`；导出的类型、函数写 Go doc 注释。
- 错误处理：
  - 返回错误并用 `fmt.Errorf("context: %w", err)` 包装；
  - 错误上下文使用小写开头，避免泄漏敏感信息；
  - 配置错误在启动期失败，不要在请求路径 panic；
  - 不要吞掉错误或静默降级到不可预期行为。
- 日志：
  - 只用 `log/slog`，日志输出到 stderr；
  - 使用结构化键值对（`slog.Debug("...", "key", value)`），不要用 `log.Printf`/`fmt.Printf`；
  - 热路径先 `if logging.Enabled(level) { ... }` 再构造字段；
  - 用户可见的丢弃原因、计数、请求路径日志保持字段名稳定（`upstream`、`query`、`reason`、`total`、`reason_total` 等）。
- 上游子系统约束：
  - 连接只在单次请求租借期内使用，禁止多个 goroutine 共享同一个 `*dns.Conn`；成功返回池、超时/错误/取消关闭丢弃；
  - 空闲连接池有界（`maxIdleConnsPerAddr`），DoT 启用 TLS session cache；
  - `filter` 校验、丢弃原因常量、日志字段稳定；`filter = "user"` 不修改原始 `dns.Msg`，共享只读 section 时 Extra 必须另行构造；
  - 健康状态记录失败次数、冷却与 EWMA RTT，健康地址保持配置顺序；`hedge_delay` 默认 0 关闭，避免默认放大上游流量。
- 并发：
  - `Server.ServeDNS` 并发执行；共享状态必须加锁或使用不可变只读数据；
  - 缓存 wire、请求消息和响应消息不要跨 goroutine 共享可变引用；单飞等待者只读共享不可变 wire，并各自重写 ID；
  - `sync.Pool` 归还前恢复切片长度，缓冲区不足时不要强行写回池。
- 配置/CLI：
  - 新配置项必须有默认值、启动期校验和 README 示例；
  - 命令行覆盖配置的优先级要明确（目前 `-v/-vv` > HCL `log_level`）；
  - 不要破坏无参默认运行（内嵌默认配置 + 内嵌列表）和 `-test` 走真实链路的行为。
- 测试：
  - 单元测试用表驱动、独立、可重复；避免依赖公网、时间和全局日志输出；
  - 测试异常路径、边界值（空列表、非法 duration/size、无 SOA 负应答、多地址超时等）；
  - 不要为了通过测试而修改外部网络/环境；网络相关能力用 opt-in benchmark/test。

## 8. 已知限制与常见坑

- 服务端目前只有 UDP listener，没有 TCP DNS listener；上游有 TCP/DoT 客户端，但没有 DoH 客户端/服务端。
- `-test` 目前只查 A 记录；临时 listener 监听 `127.0.0.1` 的随机 UDP 端口，查询走正常 `ServeDNS`。
- 防污染 `user` 模式无法检查 IP 头中的 IP ID/DF，也无法在用户态可靠阻止伪造 TCP RST；需要 neatdns 等价效果使用 `kernel` 模式并部署 README 的 iptables/BPF 规则。
- 多上游正常按配置顺序尝试，失败地址在短暂冷却期内降级；可配置 `hedge_delay` 做延迟并发对冲，默认关闭。地址越多，全部超时时的最坏延迟越高（每次 attempt 上限由 `timeout` 控制，默认 2 秒）。
- 列表在进程启动时加载并内嵌到二进制；更新列表必须重新构建/重启或部署新 Release。
- 缓存 `max_size` 是近似统计，分片预算下高热度 shard 可能先于全局总量淘汰；`minimal-responses`、限流、ACL、RPZ、fail2ban、统计接口和信号热重载尚未实现（配置/列表变更需重启服务）。
- Go 模块的 `origin` 是 SSH 地址；迁移仓库后若 `git pull` 报找不到 `refs/heads/master`，检查 `git config remote.origin.fetch` 应为 `+refs/heads/*:refs/remotes/origin/*`，不要沿用旧 `Xuanwo/atomdns` 的 master-only refspec。
- 每日发布 workflow 运行期间可能有人类提交推送到 `main`；推送步骤必须保留 `fetch + rebase + 重试`，否则会出现 `HEAD -> main (fetch first)`。
