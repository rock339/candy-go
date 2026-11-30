# Candy Go

> 本项目由 AI 生成。

使用 Go 对 [candy](https://github.com/lanthora/candy) 客户端进行 1:1 重构，仅支持 **Debian/Linux**。服务端由 [cacao](https://github.com/lanthora/cacao) 提供。

当前版本：**0.2.1**

## 特性

- 与 candy 协议逐字节兼容，可直接连接 cacao。
- WebSocket 控制连接，支持 `ws://` 与 `wss://`。
- 支持 DHCP 动态地址与静态 TUN 地址。
- SHA-256 认证、虚拟 MAC 校验。
- AES-256-GCM 端到端加密 P2P。
- STUN 探测、UDP 打洞、心跳与状态机。
- 多 WebSocket 数据连接（1-8 条）与数据面 relay。
- 路由中继、RTT 路由表、服务端系统路由下发。
- 广播、组播与主动发现。
- 地址与虚拟 MAC 持久化。

## 构建

要求 Go 1.22 或更高版本。建议使用最新的 Go 1.25.x/1.26.x 工具链构建，以包含标准库安全修复。

```bash
git clone https://github.com/rock339/candy-go.git
cd candy-go
go build -o candy ./cmd/candy
```

安装：

```bash
sudo install -m 0755 candy /usr/local/bin/candy
sudo cp candy.cfg /etc/candy.cfg
```

## 运行要求

- Debian/Linux，需要 root 或 `CAP_NET_ADMIN`。
- 需要 `/dev/net/tun`。
- 默认创建名为 `candy` 的 TUN 设备，配置 `name` 后为 `candy-<name>`。
- 使用原生 ioctl 配置地址与 MTU，使用 netlink 添加路由。

## 配置

命令行参数优先级高于配置文件。

| 参数 | 说明 | 默认值 |
| --- | --- | --- |
| `-c, --config` | 配置文件路径 | 空 |
| `-m, --mode` | 工作模式，仅支持 `client` | `client` |
| `-w, --websocket` | 信令地址，支持 `ws://` 与 `wss://` | 必填 |
| `-p, --password` | 认证与 P2P 加密密码 | 空 |
| `-n, --name` | TUN 设备名后缀 | 空 |
| `-t, --tun` | 静态 TUN 地址；省略则请求 DHCP | 空 |
| `--strict` | 丢弃源/目的不在 TUN 网段内的报文 | `false` |
| `-s, --stun` | STUN 服务地址 | 空 |
| `--discovery` | 主动发现间隔（秒），0 表示关闭 | `0` |
| `-r, --route` | 中继路由开销，0 表示关闭 | `0` |
| `--port` | P2P 本地 UDP 端口，0 由系统分配 | `0` |
| `--connections` | WebSocket 连接数（1-8） | `1` |
| `--mtu` | TUN 设备 MTU | `1400` |
| `--localhost` | 用于 P2P 的本地 IPv4 地址 | 自动探测 |
| `--insecure` | `wss://` 跳过证书校验，仅用于调试 | `false` |
| `--ca` | 自定义 PEM CA 文件，用于校验 `wss://` | 空 |
| `--debug` | 输出调试日志 | `false` |
| `--no-timestamp` | 日志不显示时间戳 | `false` |
| `--logdir` | 日志写入 `<dir>/app.log` 并轮转 | 空 |
| `-v, --version` | 打印版本号 | - |

配置文件示例见 [candy.cfg](candy.cfg)。服务端选项 `dhcp`、`sdwan` 会被忽略，请在 cacao 中配置。

配置文件同样支持 `logdir`（日志目录），与命令行 `--logdir` 等价；`storage` 固定为 `/var/lib/candy`，配置为其他路径时会给出提示并忽略。

## 示例

```bash
# 静态地址
./candy -w wss://server.example.com/user -p password -t 192.168.202.1/24

# 动态地址（DHCP）+ STUN
./candy -w wss://server.example.com/user -p password -s stun://stun.example.com

# 启用发现与中继
./candy -w wss://server.example.com/user -p password \
  -s stun://stun.example.com --discovery 300 -r 5

# 使用配置文件
./candy -c /etc/candy.cfg
```

cacao 通过 WebSocket 路径区分用户与网络：`wss://canets.org/<username>`、`wss://canets.org/<username>/<netname>`。

## 持久化

状态保存在 `/var/lib/candy/`，格式与上游一致：

```
address/<name>   最近一次分配的地址
vmac/<name>      虚拟 MAC
```

## systemd

```ini
[Unit]
Description=Candy Go client
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/local/bin/candy --no-timestamp -c /etc/candy.cfg
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

## 协议兼容性

- 消息类型与字段布局与上游一致：`AUTH/FORWARD/DHCP/PEER/VMAC/DISCOVERY/ROUTE/MULTI/JOIN/GENERAL`。
- 认证哈希：`SHA-256(password || IPv4 || big-endian int64 timestamp)`。
- P2P 密钥：`SHA-256(password || 隧道地址反序字节)`，报文为 `IV(12) || TAG(16) || CIPHERTEXT`，算法 AES-256-GCM。
- WebSocket PING 负载：`candy::linux::<version>::<hostname>`。
- 多连接通过 `MULTI` 协商，数据连接以 `JOIN` 加入，仅承载 `FORWARD`。

## 限制

- 仅支持 Debian/Linux 客户端，不包含服务端。
- `wss://` 默认校验服务端证书；使用自签证书时通过 `--ca` 指定 CA，或显式加 `--insecure` 关闭校验（不推荐）。

## 许可证

[GNU General Public License v3.0](LICENSE)。

## 版本

### 0.2.1

修复：

- P2P 收包缓冲由固定 1500 字节改为 64 KiB。此前 MTU ≥1452 时，线上报文（MTU+49）超过缓冲被截断，解密失败后静默丢弃，表现为「小包通、大包不通」；现在支持到 MTU 9000。

### 0.1.5

修复与优化：

- `wss://` 默认校验证书；新增 `--ca` 指定私有 CA，`--insecure` 显式关闭校验（仅调试）。
- STUN 响应校验源 IP、源端口和 transaction ID，拒绝伪造的公网映射。
- DHCP/expected-address 响应校验时间戳与密码哈希，拒绝不属于本次请求的地址下发。
- STUN 解析/DNS 失败或 P2P UDP socket 初始化失败时降级为中继，不再拆掉已建立的 WebSocket/TUN。
- 重连改为指数退避并加入抖动（1 秒到 30 秒），稳定连接后重置。
- 地址变化时持续持久化，不再只保存第一次分配的地址。
- TUN 设备已存在但地址变化时重新配置，不再保留旧地址。
- 状态文件名清洗特殊字符并追加哈希后缀，避免路径穿越和重名。

### 0.1.4

修复与优化：

- 启动时校验 `tun` 配置，非法 CIDR 直接报错退出，避免静默失效。
- 最后一个数据连接退出时正确清空 relay 队列，避免重连后补发陈旧报文。
- 解密循环改为逐包读取当前 AEAD，地址重新下发后不再使用旧密钥。
- 控制连接空闲时按上游策略每秒重发 PING，降低单次丢包导致的误断线。
- 数据连接线程纳入 WaitGroup，关闭流程与上游一致。
- 修复关闭与 UDP socket 初始化竞态导致的文件描述符泄漏。
- 日志轮转重新打开失败时返回错误，不再空指针 panic。
- `discovery` 间隔改用 uint64 计算，避免极端配置触发除零 panic。
- 配置文件路径识别会跳过选项值，避免误判以 `-c=`/`-config=` 开头的参数值。
- 重复下发系统路由（EEXIST）不再导致客户端退出。
- 重复下发 TUN 地址不再重复创建设备。
- 数据连接空闲超时与上游一致（30 秒）。

### 0.1.3

修复与优化：

- 中继快速收敛：DELAY/ROUTE 刷新周期由 60 秒缩短为 5 秒，中继故障切换从最长约 60 秒降至约 5–8 秒。
- 配置文件支持 `logdir`，与 `--logdir` 等价。
- `storage` 固定为 `/var/lib/candy`；配置为其他路径时提示并忽略，不再产生无意义的 unknown 告警。
- 新增 `logdir` 配置解析测试。

### 0.1.2

修复与优化：

- 支持 Go flag 形式的 `-config`、`-config=` 参数，配置文件不再被忽略。
- `Manager` 的 `tunAddr`/`aead` 增加 `RWMutex` 保护，消除消息循环与收发循环之间的竞态。
- 修复启动窗口内 SIGTERM 可能丢失的问题，实例创建后立即补检退出信号。
- WebSocket 拨号成功后复查关闭状态，避免 `Shutdown` 之后的连接泄漏。
- `version.Version` 改为变量，支持 `-ldflags "-X ..."` 注入版本号。
- 新增并发状态、关闭后拨号、配置路径等回归测试。

### 0.1.1

修复与优化：

- 修复 TUN 读取缓冲区复用导致出队报文被后续读取覆盖的问题。
- WebSocket 增加 1 MiB 帧大小限制，降低超大帧导致的内存风险。
- 数据报文队列增加 4096 上限，系统路由增加 4096 上限。
- 系统路由目的地址按掩码规范化后再写入内核。
- STUN 映射地址增加 IPv4 family 校验，忽略 IPv6 结果。
- 修复 `Shutdown` 与 `Run` 的竞态，避免收到退出信号后客户端被重新拉起。
- 修正数据连接重连退避的上限计算，与原仓库行为一致。
- TUN 状态读写改用 `RWMutex`，降低报文热路径锁竞争。
- 升级 `gorilla/websocket` 至修复弱随机掩码问题的版本。
- 清理未使用字段；`go vet`、`staticcheck`、`govulncheck` 均无问题。

### 0.1.0

candy 客户端 Go 重构版，仅支持 Debian/Linux。
