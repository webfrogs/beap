# beap

`beap` 是 `Bpf Enhanced Auto Proxy` 的缩写，读音类似 "Beep"，听起来短小精悍。

`beap` 是一个 Linux 透明代理辅助工具。它通过 cgroup eBPF 和一个小型 Go 转发器，把选定本地进程的 TCP 连接重定向到 SOCKS5 代理。

当前实现能力：

- 为选定的进程加载 cgroup eBPF 程序
- 按 Linux 任务命令名选择需要代理的进程
- 将匹配进程的 IPv4 TCP `connect(2)` 调用重定向到本地透明代理监听端口
- 在 eBPF map 中记录原始目标地址
- 通过 `SO_ORIGINAL_DST` 将原始目标地址暴露给 Go 转发器
- 通过 SOCKS5 代理连接到原始目标地址

## 状态

项目仍在活跃开发中。配置文件解析尚未实现；运行时配置目前定义在 `config/config.go` 中。

默认值：

```text
透明代理端口:      2089
SOCKS5 代理:       127.0.0.1:1091
```

可以用一个或多个 `--program` 按名称选择进程，也可以用 `--cgroup` 选择一个 cgroup v2 子树。进程名会和 `task comm`
匹配，而 `task comm` 最多只有 15 字节。

## 要求

- Linux，并且 cgroup v2 挂载在 `/sys/fs/cgroup`
- root 权限，或具备加载和附加 eBPF 程序的等效权限
- 内核支持 cgroup `connect4`、`sockops` 和 `getsockopt` eBPF
- 一个正在运行且不需要认证的 SOCKS5 代理
- Go，用于构建用户态转发器
- 重新构建 eBPF object 时需要 `clang`、`bpftool`，以及位于 `/sys/kernel/btf/vmlinux` 的 kernel BTF

## 构建

生成 eBPF object：

```sh
make ebpf
```

构建 Linux amd64 二进制：

```sh
make linux_amd64
```

生成的二进制文件会写入：

```text
build/beap_linux_amd64
```

开发时也可以直接运行：

```sh
sudo go run .
```

## 使用

`beap` 必须以 root 身份运行，因为它需要加载并附加 eBPF 程序，还需要打开透明代理监听端口。

每个 beap 实例选择以下一种模式。两种模式都可以直接在宿主机上运行，也可以使用
`ghcr.io/webfrogs/beap:latest` 镜像在 Docker 中运行。

### 进程名模式（`--program`）

已知哪些程序会发起连接时，使用此模式。beap 会匹配系统中所有同名进程。
名称不同的子进程需要单独添加一个 `--program` 参数。

```sh
sudo ./build/beap_linux_amd64 --program agy --program curl
```

运行时需要使用 host 网络、挂载 host cgroup，并提供 eBPF 所需权限：

```sh
docker rm -f beap 2>/dev/null || true; docker run --pull=always -d \
  --name beap \
  --restart=always \
  --privileged \
  --network host \
  --pid host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  ghcr.io/webfrogs/beap:latest \
    --socks5-addr 127.0.0.1:1091 \
    --program agy \
    --program curl
```

使用 `--network host` 时，`127.0.0.1:1091` 指的是 host 上监听的 SOCKS5
代理。如果你的代理监听在其他地址，请修改 `--socks5-addr`。
按名称选择时，每个需要代理的命令名传入一次 `--program`。

然后启动命令名与 `--program` 匹配的进程。该进程新建的 IPv4 TCP 连接会通过配置的 SOCKS5 代理转发。

### Cgroup 模式（`--cgroup`）

需要代理某个应用及其后代进程时，使用此模式。beap 根据进程是否属于指定的
cgroup v2 子树来选择流量，名称不同的辅助进程也会被覆盖。

#### 1. 创建目标 cgroup

在 Linux 宿主机上执行：

```sh
sudo mkdir -p /sys/fs/cgroup/beap-target
```

#### 2. 启动 beap

以下两种启动方式任选其一。直接在宿主机上运行：

```sh
sudo ./build/beap_linux_amd64 --cgroup /sys/fs/cgroup/beap-target --socks5-addr 127.0.0.1:1091
```

`--cgroup` 接受 `/sys/fs/cgroup` 下已存在的子树的绝对路径，与 `--program` 互斥。

在 Docker 中运行 beap：

```sh
docker run --pull=always -d --name beap \
  --privileged --network host --pid host --cgroupns host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  ghcr.io/webfrogs/beap:latest --cgroup /sys/fs/cgroup/beap-target --socks5-addr 127.0.0.1:1091
```

#### 3. 在目标 cgroup 中启动 `agy`

等 beap 开始监听后，在宿主机上打开另一个终端，以普通用户执行：

```sh
sh -c '
  printf "%s\n" "$$" | sudo tee /sys/fs/cgroup/beap-target/cgroup.procs >/dev/null || exit 1
  printf "agy PID: %s\n" "$$" >&2
  exec agy "$@"
' agy
```

启动 shell 通过 `sudo` 将自己的 PID 写入 `cgroup.procs`，加入 `beap-target`。
随后 `exec` 以你的普通用户身份启动 `agy`，沿用同一个 PID。
运行其他程序时，替换两处 `agy`，并把参数追加在最后一个程序名后面。

#### 4. 确认归组

在 `agy` 运行期间，另开一个终端执行以下命令，把 `12345` 替换为启动时打印的 PID：

```sh
cat /proc/12345/cgroup
```

输出应包含 `0::/beap-target`。此后创建的子进程会继承该 cgroup，即使运行其他可执行文件也仍在组内。
迁移已运行的进程时，它此前创建的子进程仍留在原组。beap 和上游 SOCKS5 服务应留在目标子树外。

运行桌面应用时，先完全退出已有实例，包括托盘和后台进程。然后在桌面会话的终端里，
用上面的脚本直接启动应用的可执行文件。`gtk-launch` 等启动器可能通过 D-Bus
另行启动应用，单实例应用也可能把请求交给已经运行的实例。这两种情况下，脚本打印的 PID
只对应被脚本直接启动的进程。请用 `/proc/<PID>/cgroup` 检查实际发起连接的进程，
包括独立的网络辅助进程。如果该进程由桌面服务启动，需要在该服务的启动配置中指定目标
cgroup，或让 beap 指向该服务实际使用的专用 cgroup。

如果应用也在 Docker 里运行，在应用容器上设置 `--cgroup-parent`，并让 beap 指向该父 cgroup。
Docker 使用 systemd 驱动时，可以使用已启动的专用 slice，例如 `beaptarget.slice`，
对应 beap 路径 `/sys/fs/cgroup/beaptarget.slice`。应用容器也使用 `--network host`，
以共享转发器的 loopback 接口。

### 可选 UDP DNS 重定向

通过 `--dns-addr IPv4:端口` 指定 UDP DNS 服务：

```sh
sudo beap --program agy --socks5-addr 127.0.0.1:1091 --dns-addr 127.0.0.1:1053
```

启用后，选中的进程发往 IPv4 UDP/53 的请求（包括 loopback
地址）会重定向到指定服务，同时恢复应用看到的响应来源和 `getpeername()`
结果。支持 UDP `connect()` 和 `sendto()` / `sendmsg()`；代理自身不被重定向。
目标必须是提供 UDP DNS 的 IPv4 地址和非零端口，不接受域名或 IPv6。
此流量直接发送给指定服务，不经过 SOCKS5，也不会转换成 DNS over TCP。
未配置该参数时，不加载额外 DNS hook 和 map，保留现有行为。

DNS 日志默认关闭。在配置 `--dns-addr` 的同时添加 `--dns-log`，即可将
被重定向的 UDP DNS 查询和响应写入标准日志
（stderr），记录 socket 标识、原始 DNS 地址、指定 DNS 服务、查询 ID、域名、
记录类型、响应状态，以及响应中的记录值和 TTL。单独使用 `--dns-log`
而未配置 `--dns-addr` 会报配置错误。未开启日志时，不加载日志采集 hook
和 map。例如：

```sh
sudo beap --program agy --dns-addr 127.0.0.1:1053 --dns-log
```

```text
dns receive socket=42 original=8.8.8.8:53 resolver=127.0.0.1:1053 kind=response id=123 rcode=RCodeSuccess truncated=false questions="example.com. TypeA" answers="example.com. TypeA ttl=60 93.184.216.34"
```

日志通过只读的 cgroup 收发包 hook 和 ring buffer 采集，不改变转发行为。
仅记录本工具重定向的 IPv4 UDP DNS，不记录 TCP DNS、直连回退或代理进程的
查询。单条报文最多采集 4096 字节，超出时记录 `capture_truncated=true`；
格式异常时记录 `malformed`。日志为尽力采集，丢失事件会汇总输出
`dns log dropped=...`；未收到响应的查询不会生成解析结果日志。

每个 socket 固定记录一个原始 DNS 目标，随 socket 关闭自动回收。如果同一
socket 向其他 DNS 地址发送请求，这些请求保持直连，以避免并发或延迟响应
被错误归属。原本就发往指定服务的请求保持直连；不要在同一 socket 中混合
查询指定服务和被重定向的服务，否则仅凭地址 hook 无法区分它们的响应。

如果应用通过 IPC 委托独立 resolver 进程解析，配置的选择范围必须包含实际发送
UDP 请求的进程。该功能不会接管 IPv6 DNS、DoH 或 DoT。

### 示例：Antigravity CLI

有些 CLI 工具无法通过环境变量代理自己的流量。例如，Antigravity CLI 的流量由名为 `agy` 的进程发起，以 root 身份运行 `beap`，并把 `agy` 的 TCP 流量转发到本地 `1091` 端口上的 SOCKS5 代理。使用 `--program agy` 代理 Antigravity CLI 进程：

```sh
sudo beap --socks5-addr 127.0.0.1:1091 --program agy
```

也可以使用 Docker 运行同样的 Antigravity 代理配置：

```sh
docker rm -f beap 2>/dev/null || true; docker run --pull=always -d \
  --name beap \
  --restart=always \
  --privileged \
  --network host \
  --pid host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  ghcr.io/webfrogs/beap:latest \
    --socks5-addr 127.0.0.1:1091 \
    --program agy
```

显示构建版本信息：

```sh
./build/beap_linux_amd64 -v
```

可用参数：

```text
-tproxy-port 2089             透明代理监听端口
-socks5-addr 192.168.110.32:1091
                               SOCKS5 代理地址
-program agy                  需要代理的进程名；代理多个程序时重复传入
-cgroup /sys/fs/cgroup/beap-target  代理指定 cgroup v2 子树；与 -program 互斥
-dns-addr 127.0.0.1:1053       可选的 IPv4 UDP DNS 重定向地址；默认禁用
-dns-log                      记录 UDP DNS 查询和响应；默认关闭，需配置 -dns-addr
-f                            预留给未来的配置文件功能
-v                            显示构建版本信息
```

## 工作原理

1. `beap` 加载嵌入的 `hook/kern/tproxy.o` eBPF object。
2. 它将透明代理端口、自身进程 ID 和进程选择配置写入 eBPF map。
3. 流量 hook 附加到根 cgroup 或指定子树。转发器使用的 `getsockopt` hook 始终附加到根 cgroup。
4. 对于匹配的 IPv4 TCP 连接，eBPF 会保存原始目标地址，并把 connect 目标改写为 `127.0.0.1:<tproxy-port>`。
5. Go 转发器接收本地连接，通过 `SO_ORIGINAL_DST` 获取原始目标地址，发起 SOCKS5 `CONNECT`，然后在两个连接之间复制数据。

## 限制

- 通用代理仅支持 IPv4 TCP；尚未实现通用 UDP 和 IPv6 重定向。
- 可选 DNS 重定向仅支持 IPv4 UDP/53；DNS TCP 流量仍走现有 TCP 代理逻辑。
- 尚未实现 SOCKS5 用户名/密码认证。
- 已存在的连接不会受影响；只有新的 `connect(2)` 调用可以被重定向。

## License

MIT
