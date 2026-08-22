# qdoh

CoreDNS DNS-over-HTTPS 插件。独立运行 HTTPS 服务器，同时提供 `/dns-query`（RFC 8484）和 `/resolve`（JSON）两个端点。

## 特性

- 独立 HTTPS 服务器，不依赖 CoreDNS 内置 `ServerHTTPS`
- `/dns-query` — 标准 DoH 端点（RFC 8484，GET/POST）
- `/resolve` — JSON 解析接口（GET）
- EDNS0 Client Subnet 注入（`cip` 参数或自动提取）
- 支持 `X-Forwarded-For`、`X-Real-IP` 反向代理头
- 可选 HTTP/3（QUIC）支持
- 平滑 reload（SO_REUSEPORT）
- 与官方插件兼容（forward、cache、log、hosts 等）

## 编译安装

```bash
git clone https://github.com/coredns/coredns.git coredns
cd coredns
git clone https://github.com/qist/qdoh.git plugin/qdoh

# 应用上游补丁（注册 qdoh 传输协议）
patch -p1 < plugin/qdoh/qdoh.patch

# 生成代码并编译
go generate
make
```

### 补丁说明

`qdoh.patch` 修改 4 个上游文件（共 +19 行）：

| 文件 | 改动 |
|------|------|
| `plugin/pkg/transport/transport.go` | +3 行：`QDOH` 常量和端口 |
| `plugin/pkg/parse/transport.go` | +4 行：`qdoh://` 协议识别 |
| `core/dnsserver/register.go` | +9 行：端口默认值 + 服务器创建 |
| `plugin.cfg` | +1 行：`qdoh:qdoh` 指令注册 |

## 配置

```corefile
qdoh://.:443 {
    qdoh {
        tls /path/to/fullchain.crt /path/to/private.key
        edns0 on
        resolve
        quic
    }
    forward . 8.8.8.8 1.1.1.1 {
        max_concurrent 1000
    }
    log . "{remote} {type} {name} {class} {size} {rcode} {duration}"
    reload 6s
    loadbalance
}
```

### 指令说明

`qdoh {}` 块内指令（qdoh 自有）：

| 指令 | 说明 |
|------|------|
| `tls <cert> <key>` | TLS 证书和私钥路径（必填） |
| `edns0 on/off` | 自动注入 EDNS0 Client Subnet（默认 on） |
| `resolve` | 启用 `/resolve` JSON 接口 |
| `quic` | 启用 HTTP/3（QUIC），同端口 UDP 监听 |

`qdoh {}` 块外指令（CoreDNS 官方）：

| 指令 | 说明 |
|------|------|
| `forward` | 上游 DNS 转发 |
| `log` | 请求日志 |
| `reload` | 配置热重载 |
| `loadbalance` | 负载均衡 |
| `cache` | DNS 缓存 |
| `hosts` | hosts 文件解析 |

### 端口

`qdoh://` 后的地址指定监听端口，默认 443：

```
qdoh://.:443       # 所有接口，端口 443
qdoh://.:8443      # 所有接口，端口 8443
qdoh://127.0.0.1:443   # 仅本地
```

## 接口

### GET/POST /dns-query

标准 DNS-over-HTTPS（RFC 8484）：

```bash
# GET
curl -sk "https://localhost:443/dns-query?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB"

# POST
curl -sk -X POST -H "Content-Type: application/dns-message" \
  --data-binary @query.bin "https://localhost:443/dns-query"
```

### GET /resolve

```bash
curl -sk "https://localhost:443/resolve?name=example.com"
curl -sk "https://localhost:443/resolve?name=example.com&type=AAAA"
curl -sk "https://localhost:443/resolve?name=example.com&cip=8.8.8.8"
```

响应：

```json
{
  "Name": "example.com.",
  "Type": "A",
  "Status": 0,
  "TTL": 300,
  "Answer": [
    {"name": "example.com.", "type": "A", "ttl": 300, "data": "93.184.216.34"}
  ]
}
```

## EDNS0 Client Subnet

| edns0 | cip 参数 | /dns-query | /resolve |
|-------|----------|------------|----------|
| on（默认） | 无 | 自动提取客户端 IP | 自动提取客户端 IP |
| on（默认） | 有 | 自动提取客户端 IP | 以 cip 为准 |
| off | 无 | 不注入 | 不注入 |
| off | 有 | 不注入 | 以 cip 为准 |

客户端 IP 优先级：`X-Forwarded-For` > `X-Real-IP` > `RemoteAddr`

**注意**：ECS 生效需要上游 DNS 支持 EDNS0 Client Subnet（如 8.8.8.8、1.1.1.1）。

## 日志

使用 CoreDNS 官方 `log` 插件，配置在 `qdoh {}` 块外面：

```
log . "{remote} {type} {name} {class} {size} {rcode} {duration}"
```

`{remote}` 会自动显示真实客户端 IP：当请求经过 nginx 等反向代理时，会从 `X-Forwarded-For` / `X-Real-IP` 头提取真实 IP，而非代理地址。

IP 优先级：`X-Forwarded-For`（第一个 IP）> `X-Real-IP` > TCP 连接地址

支持的占位符：

| 占位符 | 说明 | 示例 |
|--------|------|------|
| `{remote}` | 客户端 IP（自动识别代理头） | `203.0.113.5` |
| `{port}` | 客户端端口 | `52341` |
| `{type}` | 查询类型 | `A` |
| `{name}` | 查询域名 | `example.com.` |
| `{class}` | 查询类 | `IN` |
| `{proto}` | 协议 | `udp` |
| `{size}` | 请求大小 | `45` |
| `{rcode}` | 响应码 | `NOERROR` |
| `{rsize}` | 响应大小 | `120` |
| `{duration}` | 耗时 | `0.002s` |
| `{>id}` | 请求 ID | `12345` |
| `{>opcode}` | 操作码 | `0` |
| `{>do}` | DNSSEC OK | `false` |
| `{>bufsize}` | 缓冲区大小 | `4096` |
| `{>rflags}` | 响应标志 | `qr,rd,ra` |

## 插件兼容性

qdoh 通过标准 `dns.ResponseWriter` 接口和 `context.Context` 传递请求，与官方插件兼容：

| 插件 | 兼容 | 说明 |
|------|------|------|
| forward | ✅ | 正常转发 |
| cache | ✅ | 正常缓存 |
| hosts | ✅ | 正常读取 hosts 文件 |
| log | ✅ | 可记录请求日志 |
| loadbalance | ✅ | 正常负载均衡 |
| rewrite | ✅ | 正常改写 |
| dnssec | ✅ | 正常签名 |
| template | ✅ | 正常模板 |
| errors | ✅ | 正常错误处理 |
| dnstap | ✅ | RemoteAddr 已设置 |
| acl | ✅ | 可基于 IP 过滤 |
| metrics | ✅ | server_addr 标签正确填充为 `qdoh://<addr>` |
| k8s_external | ✅ | 通过 dnsserver.Server stub 获取上下文 |
| view | ✅ | 通过 dnsserver.Server stub 获取上下文 |

## 反向代理

当 qdoh 位于 nginx 等反向代理后面时，`log` 插件的 `{remote}`、`acl` 插件的 IP 过滤、`dnstap` 等都会自动使用 `X-Forwarded-For` / `X-Real-IP` 中的真实客户端 IP，无需额外配置。

nginx 配置示例：

```nginx
location /dns-query {
    proxy_pass https://coredns:443;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
location /resolve {
    proxy_pass https://coredns:443;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

配置后，日志将显示真实客户端 IP 而非 nginx 地址：

```
[INFO] 203.0.113.5 A www.example.com. IN 45 NOERROR 0.002s
```

## 架构

```
qdoh 独立服务器（:443）
├── TCP (HTTPS/2, HTTP/1.1)
│   ├── /dns-query → RFC 8484 解码 → 插件链 → DNS 二进制响应
│   ├── /resolve   → HTTP 参数 → 插件链 → JSON 响应
│   └── EDNS0 Client Subnet 注入
└── UDP (HTTP/3 QUIC)  [quic 指令开启]
    ├── /dns-query → 同上
    └── /resolve   → 同上
```

与 CoreDNS 内置 DoH 服务器完全独立，互不干扰。

## 文件说明

```
plugin/qdoh/
├── qdoh.patch       # 上游补丁（+19 行）
├── README.md        # 本文档
├── setup.go         # 插件注册、配置解析、插件链编译
├── server.go        # HTTPS/HTTP3 服务器、SO_REUSEPORT、平滑 reload
├── handler.go       # /dns-query HTTP 处理器、RFC 8484 编解码
├── resolve.go       # /resolve JSON 处理器、EDNS0 注入
├── edns0.go         # EDNS0 Client Subnet、客户端 IP 提取
├── writer.go        # dns.ResponseWriter 实现
└── *_test.go        # 测试用例
```
