# dsh-webscrape

给 DeepSeek Harness 加上网页抓取能力：抓取任意 HTTP(S) 页面，返回标题、正文（Markdown 或纯文本）和链接清单。

![license](https://img.shields.io/badge/license-MIT-blue)
![dsh-plugin](https://img.shields.io/badge/dsh-plugin-orange)

## 功能

- **`web_scrape` 工具**：抓取一个 URL，返回最终地址、HTTP 状态、页面标题、正文和链接清单。
- 正文模式：`auto`（主内容 Markdown + 链接，默认）/ `full`（整页 Markdown + 链接）/ `text`（主内容纯文本）/ `links`（仅链接清单）。
- **SSRF 防护**：仅 http/https、拒绝内嵌凭据、逐跳 DNS 校验并拦截内网/回环/链路本地/CGNAT/组播/保留地址（IPv4 + IPv6，含 IPv4-mapped）；8 MiB 响应上限、30s 超时、5 跳重定向上限（均可配置）。
- 同时把自己注册为 `ctx.web` 的 fetch provider（`id: dsh-webscrape`），标准 web seam 以后启用 `web_fetch` 时可直接复用。

## 安装

```bash
dsh plugin --profile web add github:Arthu77/dsh-webscrape
# 然后重启
dsh web
```

## 使用

```text
web_scrape(url="https://example.com", mode="auto")
```

| mode | 说明 |
| --- | --- |
| `auto` | 主内容转 Markdown + 链接清单（默认） |
| `full` | 整页转 Markdown + 链接清单 |
| `text` | 主内容转纯文本 |
| `links` | 仅链接清单 |

## 为什么存在

官方 harness 出于 SSRF 防护考量默认禁用了网页抓取（`tool-web` 行 `fetch: false`，不挂 fetch provider）。这个插件以独立包提供抓取能力，并把 SSRF 防护一起带上。

## SSRF 防护细节

- 仅 `http:` / `https:`；URL 内嵌凭据直接拒绝。
- 每个跳转（含手动跟随的重定向）都做 DNS 解析，拒绝回环、私网、链路本地、CGNAT、组播、保留、文档网段（IPv4 和 IPv6，含 IPv4-mapped IPv6）。
- DNS 解析出的地址容忍 IPv6 ULA（`fc00::/7`）：fake-ip DNS 代理（Clash 类 TUN）会把公网域名映射到合成 ULA 段，此时 ULA 表示"代理在管路由"而非内网主机；URL 里直接写 ULA 字面量仍然拦截。
- 可配置项（写在 profile `cordis.patch.yml` 的插件行里）：`timeoutMs`（默认 30000）、`maxBytes`（默认 8388608）、`maxOutputChars`（默认 200000）、`maxRedirects`（默认 5）。

## License

MIT
