# qdoh

CoreDNS 自包含 DNS-over-HTTPS 插件。独立运行 HTTPS 服务器，同时提供 `/dns-query`（RFC 8484）和 `/resolve`（JSON）两个端点，**零上游代码修改**。

## 特性

- 独立 HTTPS 服务器，不依赖 CoreDNS 内置 `ServerHTTPS`
- `/dns-query` — 标准 DoH 端点（RFC 8484，GET/POST）
- `/resolve` — JSON 解析接口（GET）
- EDNS0 Client Subnet 自动注入
- 支持 `X-Forwarded-For`、`X-Real-IP` 反向代理头
- 可选 HTTP/3（QUIC）支持
- 完全自包含，无需修改 `core/dnsserver/` 任何文件

## 编译安装

```bash
git clone https://github.com/coredns/coredns.git coredns
cd coredns
git clone https://github.com/qist/qdoh.git plugin/qdoh
sed -i '/^https3:https3$/a qdoh:qdoh' plugin.cfg
go generate
make
```

## 配置

```corefile
qdoh://.:443 {
    tls /path/to/fullchain.crt /path/to/private.key
    edns0 on
    resolve
    quic
    log . "{remote} {type} {name} {class} {size} {rcode} {duration}"
    forward . 127.0.0.1:53 {
        max_concurrent 1000
    }
    reload 6s
    loadbalance
}
```

### 指令

| 指令 | 说明 |
|------|------|
| `tls <cert> <key>` | TLS 证书和私钥路径（必填） |
| `edns0 on/off` | 自动注入 EDNS0 Client Subnet（默认 on） |
| `resolve` | 启用 `/resolve` JSON 接口 |
| `quic` | 启用 HTTP/3（QUIC），同端口 UDP 监听 |
| `log . "<format>"` | 请求日志，支持官方 replacer 占位符 |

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

## 日志

使用官方 `replacer` 格式，与 `log` 插件语法一致：

```
log . "{remote} {type} {name} {class} {size} {rcode} {duration}"
```

支持的占位符：

| 占位符 | 说明 | 示例 |
|--------|------|------|
| `{remote}` | 客户端 IP | `10.0.0.1` |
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

日志输出到 CoreDNS 标准日志，格式为：

```
[INFO] plugin/qdoh: 10.0.0.1 A example.com. IN 45 NOERROR 0.002s
```

不写 `log` 指令则不输出请求日志。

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
| metrics | ⚠️ | 可用，但 server_addr 标签为空 |
| k8s_external | ⚠️ | 需要完整 Server 上下文，不推荐搭配使用 |
| view | ⚠️ | 需要完整 Server 上下文，不推荐搭配使用 |

## 反向代理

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
├── README.md    # 本文档
├── setup.go     # 插件注册、Corefile 解析、QDOH 结构体
├── server.go    # HTTPS 服务器启动
├── handler.go   # /dns-query HTTP 处理器、RFC 8484 编解码
├── resolve.go   # /resolve JSON 处理器、响应类型、RR 数据提取
├── edns0.go     # EDNS0 Client Subnet 注入、客户端 IP 提取
└── writer.go    # dns.ResponseWriter 实现（捕获 DNS 响应）
```
