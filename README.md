# beap

`beap` means 'Bpf Enhanced Auto Proxy' and is pronounced like "Beep": short,
sharp, and compact.

`beap` is a Linux transparent proxy helper that redirects selected local TCP
connections to a SOCKS5 proxy with cgroup eBPF and a small Go relay.

The current implementation:

- loads cgroup eBPF programs for the selected workload
- selects processes by Linux task command name
- redirects matching IPv4 TCP `connect(2)` calls to a local transparent proxy
  listener
- records the original destination in eBPF maps
- exposes that destination to the Go relay through `SO_ORIGINAL_DST`
- connects to the original destination through a SOCKS5 proxy

## Status

This project is under active development. Configuration file parsing is not
implemented yet; the runtime values are currently defined in
`config/config.go`.

Default values:

```text
transparent proxy port: 2089
SOCKS5 proxy:           127.0.0.1:1091
```

Select traffic with either one or more `--program` flags or a single `--cgroup`
path. Program names are matched against `task comm`, which is limited to 15 bytes.

## Requirements

- Linux with cgroup v2 mounted at `/sys/fs/cgroup`
- root privileges, or equivalent permissions for loading and attaching eBPF
  programs
- a kernel with cgroup `connect4`, `sockops`, and `getsockopt` eBPF support
- a running no-auth SOCKS5 proxy
- Go for building the userspace relay
- `clang`, `bpftool`, and kernel BTF at `/sys/kernel/btf/vmlinux` when
  rebuilding the eBPF object

## Build

Generate the eBPF object:

```sh
make ebpf
```

Build the Linux amd64 binary:

```sh
make linux_amd64
```

The generated binary is written to:

```text
build/beap_linux_amd64
```

You can also run directly during development:

```sh
sudo go run .
```

## Usage

`beap` must run as root because it loads and attaches eBPF programs and opens a
transparent proxy listener.

Choose one of two modes per beap instance. Both can run directly on the host or
in Docker using `ghcr.io/webfrogs/beap:latest`.

### Program mode (`--program`)

Use this mode when you know the names of the programs that open connections.
Matching names are selected system-wide. A child process with a different name
needs its own `--program` entry.

```sh
sudo ./build/beap_linux_amd64 --program agy --program curl
```

Run it with host networking, host cgroup access, and enough privileges for eBPF:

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

With `--network host`, `127.0.0.1:1091` refers to a SOCKS5 proxy listening on
the host. Change `--socks5-addr` if your proxy listens on another address.
In command-name mode, use `--program` once for each command name to proxy.

Then start a process whose command name matches `--program`. New IPv4 TCP
connections from that process will be routed through the configured SOCKS5 proxy.

### Cgroup mode (`--cgroup`)

Use this mode to proxy an application and its descendants, including helpers
with different names. Selection follows membership in the chosen cgroup v2
subtree.

#### 1. Create the target cgroup

On the Linux host:

```sh
sudo mkdir -p /sys/fs/cgroup/beap-target
```

#### 2. Start beap

Run one of the following commands. To start beap directly on the host:

```sh
sudo ./build/beap_linux_amd64 --cgroup /sys/fs/cgroup/beap-target --socks5-addr 127.0.0.1:1091
```

`--cgroup` takes the absolute path to an existing subtree under
`/sys/fs/cgroup` and is mutually exclusive with `--program`.

To run beap in Docker:

```sh
docker run --pull=always -d --name beap \
  --privileged --network host --pid host --cgroupns host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  ghcr.io/webfrogs/beap:latest --cgroup /sys/fs/cgroup/beap-target --socks5-addr 127.0.0.1:1091
```

#### 3. Launch `agy` inside the target cgroup

Once beap is listening, open another terminal on the host and run this as your
regular user:

```sh
sh -c '
  printf "%s\n" "$$" | sudo tee /sys/fs/cgroup/beap-target/cgroup.procs >/dev/null || exit 1
  printf "agy PID: %s\n" "$$" >&2
  exec agy "$@"
' agy
```

Writing the launch shell's PID to `cgroup.procs` moves it into `beap-target`.
`exec` then starts `agy` with that same PID and your regular user privileges.
For another program, replace both occurrences of `agy` and append any arguments
after the final program name.

#### 4. Verify cgroup membership

While `agy` is running, open another terminal and substitute the printed PID
for `12345`:

```sh
cat /proc/12345/cgroup
```

The output should include `0::/beap-target`. New child processes inherit the
cgroup even when they run a different executable. Moving a running process
leaves its existing children in their current groups. Keep beap and the
upstream SOCKS5 service outside the target subtree.

For desktop apps, fully exit the existing instance, including any tray or
background process. Run the app's executable directly through the wrapper above
from a terminal in your desktop session. A launcher such as `gtk-launch` can
ask D-Bus to start the app separately, and a single-instance app can hand off
to an existing process. In either case, the printed PID alone does not verify
where the app runs. Check `/proc/<PID>/cgroup` for the process that opens the
connections, including any separate network helper. If it is started by a
desktop service, configure that service's launch to use the target cgroup, or
point beap at the dedicated cgroup the service uses.

If the workload also runs in Docker, set `--cgroup-parent` on the workload
container and point beap at that parent cgroup. For Docker's systemd cgroup
driver, use an active dedicated slice such as `beaptarget.slice`, and point
beap at `/sys/fs/cgroup/beaptarget.slice`. Use `--network host` on that workload
container so it shares the relay's loopback interface.

### Optional UDP DNS Redirection

Use `--dns-addr IPv4:port` to specify a UDP DNS service:

```sh
sudo beap --program agy --socks5-addr 127.0.0.1:1091 --dns-addr 127.0.0.1:1053
```

When enabled, IPv4 UDP/53 requests from selected processes, including
requests to loopback addresses, are redirected to the specified service. Reply
source addresses and `getpeername()` results are restored for the application.
UDP `connect()` and `sendto()` / `sendmsg()` are supported; the proxy process is
excluded. The target must be a literal IPv4 address and a nonzero port serving UDP
DNS; hostnames and IPv6 addresses are not accepted. Requests go directly to the
specified service, without SOCKS5 or conversion to DNS over TCP. Omitting the
option preserves existing behavior and skips loading additional DNS hooks and
maps.

DNS logging is disabled by default. Add `--dns-log` alongside `--dns-addr` to
write redirected UDP DNS queries and responses to the standard log (stderr),
including the socket identifier, original DNS endpoint,
configured resolver, query ID, names, record types, response status, and answer
values with TTLs. Using `--dns-log` without `--dns-addr` is a configuration error.
When logging is disabled, log capture hooks and maps are not loaded. For example:

```sh
sudo beap --program agy --dns-addr 127.0.0.1:1053 --dns-log
```

```text
dns receive socket=42 original=8.8.8.8:53 resolver=127.0.0.1:1053 kind=response id=123 rcode=RCodeSuccess truncated=false questions="example.com. TypeA" answers="example.com. TypeA ttl=60 93.184.216.34"
```

Read-only cgroup packet hooks and a ring buffer capture the logs without changing
forwarding behavior. Only IPv4 UDP DNS redirected by this tool is logged; TCP
DNS, direct fallback traffic, and queries from the proxy process are excluded.
Capture is limited to 4096 bytes per message; larger messages are marked
`capture_truncated=true`, and invalid messages are marked `malformed`. Logging is
best effort, with lost events reported as `dns log dropped=...`. Queries without
a response do not produce a resolution result log.

One original DNS endpoint is pinned per socket, with automatic cleanup on socket
close. Requests to other DNS endpoints on that socket pass through unchanged to
avoid misattributing concurrent or delayed responses. Requests already addressed
to the configured service pass through; do not mix those with redirected requests
on the same socket, since address hooks cannot distinguish their replies.

If an application delegates resolution to a separate resolver process over IPC,
the configured selection must cover the resolver process that sends UDP
requests. IPv6 DNS, DoH and DoT are not handled.

### Example: Antigravity CLI

Some CLI tools cannot route their own traffic through a proxy with environment
variables. For example, if Antigravity CLI traffic is created by a process named
`agy`, run `beap` as root and forward `agy` TCP traffic to a local SOCKS5 proxy
listening on port `1091`. Use `--program agy` to proxy the Antigravity CLI
process:

```sh
sudo beap --socks5-addr 127.0.0.1:1091 --program agy
```

Or run the same Antigravity proxy setup with Docker:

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

Show build version information:

```sh
./build/beap_linux_amd64 -v
```

Available flags:

```text
-tproxy-port 2089             transparent proxy listen port
-socks5-addr 192.168.110.32:1091
                               SOCKS5 proxy address
-program agy                  process name to proxy; repeat for multiple programs
-cgroup /sys/fs/cgroup/beap-target  proxy a cgroup v2 subtree; mutually exclusive with -program
-dns-addr 127.0.0.1:1053       optional IPv4 UDP DNS redirect address; disabled by default
-dns-log                      log UDP DNS queries and responses; disabled by default, requires -dns-addr
-f                            reserved for a future configuration file
-v                            show build version information
```

## How It Works

1. `beap` loads the embedded `hook/kern/tproxy.o` eBPF object.
2. It writes the transparent proxy port, its own process ID, and selector configuration into eBPF maps.
3. It attaches traffic hooks to the root or selected cgroup. The relay's
   `getsockopt` hook is attached to the root cgroup in both modes.
4. For matching IPv4 TCP connections, eBPF stores the original destination and
   rewrites the connect target to `127.0.0.1:<tproxy-port>`.
5. The Go relay accepts the local connection, asks `SO_ORIGINAL_DST` for the
   original target, opens a SOCKS5 `CONNECT`, and copies bytes in both
   directions.

## Limitations

- General proxying supports IPv4 TCP only; general UDP and IPv6 redirection are
  not implemented.
- Optional DNS redirection supports IPv4 UDP/53 only; TCP DNS traffic continues
  through the existing TCP proxy path.
- SOCKS5 username/password authentication is not implemented.
- Existing connections are not affected; only new `connect(2)` calls can be
  redirected.

## License

MIT
