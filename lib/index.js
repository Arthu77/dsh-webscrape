// dsh-webscrape — permanent DSH plugin.
// Registers the model tool `web_scrape` (SSRF-guarded fetch + HTML->Markdown +
// link extraction) and registers itself as the `ctx.web` fetch provider so the
// standard web seam works deployment-wide.
import { defineTool } from '@deepseek-ai/dsh-tools'
import { lookup } from 'node:dns/promises'

export const inject = ['tools']

const DEFAULT_CONFIG = {
  timeoutMs: 30000,
  maxBytes: 8388608, // 8 MiB response body cap
  maxOutputChars: 200000,
  maxRedirects: 5,
  userAgent: 'Mozilla/5.0 (compatible; dsh-webscrape/1.0)',
}

const SKIP_REGIONS = new Set([
  'script', 'style', 'noscript', 'svg', 'template', 'iframe', 'textarea',
  'select', 'option', 'canvas', 'object', 'embed', 'head', 'nav', 'form',
])
const MAIN_CANDIDATE_TAGS = new Set(['article', 'main', 'section', 'div'])
const HEADING_TAGS = new Set(['h1', 'h2', 'h3', 'h4', 'h5', 'h6'])

// ── SSRF guards ─────────────────────────────────────────────────────────────

function isIpLiteral(host) {
  return host.includes(':') || /^\d{1,3}(\.\d{1,3}){3}$/.test(host)
}

function isPrivateIPv4(ip) {
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true
  const [a, b] = parts
  if (a === 0 || a === 10 || a === 127) return true // 0/8, 10/8, 127/8
  if (a === 169 && b === 254) return true // 169.254/16 link-local
  if (a === 172 && b >= 16 && b <= 31) return true // 172.16/12
  if (a === 192 && b === 168) return true // 192.168/16
  if (a === 100 && b >= 64 && b <= 127) return true // 100.64/10 CGNAT
  if (a >= 224) return true // multicast + reserved
  return false
}

function isPrivateIPv6(ip, allowUla) {
  const lower = ip.toLowerCase()
  if (lower === '::' || lower === '::1') return true
  // fc00::/7 ULA. DNS-resolved hosts may legitimately land in ULA when a
  // fake-ip DNS proxy (Clash-style TUN) maps public names to a synthetic ULA
  // range — blocking that breaks every fetch. An explicit ULA literal in the
  // URL stays blocked (allowUla false) because it names an internal target.
  if (!allowUla && (lower.startsWith('fc') || lower.startsWith('fd'))) return true
  if (lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) return true // fe80::/10
  if (lower.startsWith('ff')) return true // multicast
  if (lower.startsWith('2001:db8')) return true // documentation
  const mapped = lower.match(/::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/)
  if (mapped) return isPrivateIPv4(mapped[1])
  return false
}

function isBlockedAddress(address) {
  return address.includes(':') ? isPrivateIPv6(address) : isPrivateIPv4(address)
}

async function assertPublicTarget(hostname) {
  const host = hostname.replace(/^\[|\]$/g, '')
  if (isIpLiteral(host)) {
    if (isBlockedAddress(host)) throw new Error(`refusing to fetch blocked address "${host}"`)
    return
  }
  const addrs = await lookup(host, { all: true, verbatim: true })
  if (!addrs.length) throw new Error(`no addresses for "${host}"`)
  for (const addr of addrs) {
    // DNS-resolved hosts tolerate ULA: fake-ip DNS proxies (Clash-style TUN)
    // map every public name to a synthetic ULA range, so ULA here means "the
    // proxy owns routing", not "internal host".
    const blocked = addr.address.includes(':')
      ? isPrivateIPv6(addr.address, true)
      : isPrivateIPv4(addr.address)
    if (blocked) {
      throw new Error(`refusing to fetch "${host}": resolves to blocked address ${addr.address}`)
    }
  }
}

// ── fetch with per-hop validation ──────────────────────────────────────────

async function readCapped(stream, maxBytes) {
  const reader = stream.getReader()
  const chunks = []
  let total = 0
  let truncated = false
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.length
    if (total > maxBytes) {
      const keep = maxBytes - (total - value.length)
      if (keep > 0) chunks.push(value.subarray(0, keep))
      truncated = true
      await reader.cancel().catch(() => {})
      break
    }
    chunks.push(value)
  }
  return { buf: Buffer.concat(chunks), truncated }
}

async function fetchWithGuards(urlStr, cfg, signal) {
  const url = new URL(urlStr)
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error(`unsupported protocol "${url.protocol}" (only http/https)`)
  }
  if (url.username || url.password) throw new Error('URLs with embedded credentials are not allowed')

  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(new Error(`fetch timed out after ${cfg.timeoutMs}ms`)), cfg.timeoutMs)
  const onSignal = () => controller.abort(signal && signal.reason ? signal.reason : new Error('aborted'))
  if (signal) {
    if (signal.aborted) controller.abort(signal.reason || new Error('aborted'))
    else signal.addEventListener('abort', onSignal, { once: true })
  }
  try {
    let current = url
    for (let hop = 0; hop <= cfg.maxRedirects; hop++) {
      await assertPublicTarget(current.hostname)
      const resp = await fetch(current, {
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'user-agent': cfg.userAgent,
          accept: 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8',
          'accept-language': 'zh-CN,zh;q=0.9,en;q=0.8',
        },
      })
      if (resp.status >= 300 && resp.status < 400 && resp.headers.get('location')) {
        const next = new URL(resp.headers.get('location'), current)
        if (next.protocol !== 'http:' && next.protocol !== 'https:') {
          throw new Error(`redirect to unsupported protocol "${next.protocol}"`)
        }
        await resp.arrayBuffer().catch(() => {}) // drain
        current = next
        continue
      }
      const declared = Number(resp.headers.get('content-length') || 0)
      if (declared > cfg.maxBytes) {
        throw new Error(`response too large: ${declared} bytes exceeds ${cfg.maxBytes} cap`)
      }
      const { buf, truncated } = await readCapped(resp.body, cfg.maxBytes)
      const text = new TextDecoder('utf-8', { fatal: false }).decode(buf)
      return {
        url: resp.url || current.href,
        statusCode: resp.status,
        contentType: String(resp.headers.get('content-type') || ''),
        text,
        truncated,
      }
    }
    throw new Error(`too many redirects (max ${cfg.maxRedirects})`)
  } finally {
    clearTimeout(timer)
    if (signal) signal.removeEventListener('abort', onSignal)
  }
}

// ── HTML helpers ────────────────────────────────────────────────────────────

const ENTITIES = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00a0',
  copy: '\u00a9', reg: '\u00ae', trade: '\u2122', hellip: '\u2026',
  mdash: '\u2014', ndash: '\u2013', lsquo: '\u2018', rsquo: '\u2019',
  ldquo: '\u201c', rdquo: '\u201d', middot: '\u00b7', bull: '\u2022',
  laquo: '\u00ab', raquo: '\u00bb', deg: '\u00b0', plusmn: '\u00b1',
  times: '\u00d7', divide: '\u00f7', euro: '\u20ac', pound: '\u00a3',
  yen: '\u00a5', cent: '\u00a2', sect: '\u00a7', para: '\u00b6',
}

function decodeEntities(s) {
  return String(s).replace(/&(#x?[0-9a-f]+|\w+);/gi, (m, ent) => {
    if (ent[0] === '#') {
      const code = ent[1] === 'x' || ent[1] === 'X'
        ? parseInt(ent.slice(2), 16)
        : parseInt(ent.slice(1), 10)
      if (Number.isFinite(code)) {
        try { return String.fromCodePoint(code) } catch { return m }
      }
      return m
    }
    const key = ent.toLowerCase()
    return Object.prototype.hasOwnProperty.call(ENTITIES, key) ? ENTITIES[key] : m
  })
}

function attrValue(tag, name) {
  const re = new RegExp('\\b' + name + '\\s*=\\s*("[^"]*"|\'[^\']*\'|[^\\s>]+)', 'i')
  const m = tag.match(re)
  if (!m) return undefined
  const raw = m[1]
  if (raw[0] === '"' || raw[0] === "'") return decodeEntities(raw.slice(1, -1))
  return decodeEntities(raw)
}

function extractTitle(html) {
  const m = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i)
  if (!m) return ''
  return decodeEntities(m[1]).replace(/\s+/g, ' ').trim().slice(0, 500)
}

function resolveUrl(href, base) {
  try { return new URL(href, base).href } catch { return undefined }
}

// ── main-content heuristic ─────────────────────────────────────────────────

// Returns the substring of `html` believed to hold the main content, or the
// whole input when no candidate clears the bar.
function extractMainHtml(html) {
  const tokenRe = /<!--[\s\S]*?-->|<[^>]*>|[^<]+/g
  const PRIORITY = { article: 0, main: 1, section: 2, div: 3 }
  let m
  const stack = []
  let best = null
  while ((m = tokenRe.exec(html)) !== null) {
    const tok = m[0]
    if (tok[0] === '<') {
      if (tok[1] === '/') {
        const tag = tok.slice(2, -1).trim().toLowerCase()
        if (tag === 'a') {
          for (let i = 0; i < stack.length; i++) stack[i].linkDepth = Math.max(0, stack[i].linkDepth - 1)
        }
        for (let i = stack.length - 1; i >= 0; i--) {
          if (stack[i].tag === tag) {
            const el = stack.splice(i, 1)[0]
            const score = Math.max(0, el.textLen - 2 * el.linkLen)
            if (MAIN_CANDIDATE_TAGS.has(tag) && score >= 200) {
              if (!best || score > best.score ||
                  (score === best.score &&
                   (PRIORITY[el.tag] < PRIORITY[best.tag] ||
                    (PRIORITY[el.tag] === PRIORITY[best.tag] && el.start < best.start)))) {
                best = { tag: el.tag, start: el.start, end: m.index + tok.length, score }
              }
            }
            break
          }
        }
        continue
      }
      if (tok.startsWith('<!--')) continue
      const tagMatch = tok.slice(1).match(/^([a-zA-Z][a-zA-Z0-9-]*)/)
      if (!tagMatch) continue
      const tag = tagMatch[1].toLowerCase()
      if (tok[1] === '!') continue
      if (tag === 'br' || tag === 'hr' || tag === 'img' || tag === 'meta' || tag === 'link' || tag === 'input') continue
      if (tag === 'a') {
        for (let i = 0; i < stack.length; i++) stack[i].linkDepth += 1
        continue
      }
      if (SKIP_REGIONS.has(tag)) {
        const close = html.indexOf('</' + tag + '>', m.index)
        if (close !== -1) tokenRe.lastIndex = close + tag.length + 3
        continue
      }
      stack.push({ tag, start: m.index, end: m.index + tok.length, textLen: 0, linkLen: 0, linkDepth: 0 })
      continue
    }
    const stripped = decodeEntities(tok).replace(/\s+/g, '')
    if (!stripped) continue
    for (let i = 0; i < stack.length; i++) {
      if (stack[i].linkDepth > 0) stack[i].linkLen += stripped.length
      else stack[i].textLen += stripped.length
    }
  }
  if (best) return html.slice(best.start, best.end)
  return html
}

// ── HTML -> Markdown ───────────────────────────────────────────────────────

function htmlToMarkdown(html, baseUrl) {
  const out = []
  const links = []
  const seenHref = new Set()
  const tokenRe = /<!--[\s\S]*?-->|<[^>]*>|[^<]+/g
  let m
  const listStack = []
  let liIndex = 0
  let inPre = false
  let preBuf = []
  let quoteDepth = 0
  let linkHref = null
  let linkText = ''

  const flush = (sep = '\n\n') => {
    if (out.length > 0 && out[out.length - 1] !== sep) out.push(sep)
  }
  const addLink = (href, text) => {
    const url = resolveUrl(href, baseUrl)
    if (!url || /^(javascript:|mailto:|tel:|data:|#)/i.test(url)) return
    if (seenHref.has(url)) return
    seenHref.add(url)
    links.push({ text: text.replace(/\s+/g, ' ').trim().slice(0, 200), href: url })
  }
  const closeLink = () => {
    if (linkHref) {
      const last = links[links.length - 1]
      if (last && last.href === linkHref) last.text = linkText.replace(/\s+/g, ' ').trim().slice(0, 200)
      linkHref = null
      linkText = ''
    }
  }

  while ((m = tokenRe.exec(html)) !== null) {
    const tok = m[0]
    if (tok.startsWith('<!--')) continue
    if (tok[0] === '<') {
      if (tok[1] === '/') {
        const tag = tok.slice(2, -1).trim().toLowerCase()
        if (tag === 'pre') {
          inPre = false
          out.push('```\n' + preBuf.join('').trim() + '\n```')
          preBuf = []
          flush()
          continue
        }
        if (tag === 'ul' || tag === 'ol') { listStack.pop(); flush(); continue }
        if (tag === 'li') { flush(); continue }
        if (tag === 'blockquote') { quoteDepth = Math.max(0, quoteDepth - 1); flush(); continue }
        if (tag === 'a') { closeLink(); continue }
        if (tag === 'h1' || tag === 'h2' || tag === 'h3' || tag === 'h4' || tag === 'h5' || tag === 'h6' ||
            tag === 'p' || tag === 'div' || tag === 'section' || tag === 'article' || tag === 'table' ||
            tag === 'tr' || tag === 'td' || tag === 'th') { flush(); continue }
        continue
      }
      const tagMatch = tok.slice(1).match(/^([a-zA-Z][a-zA-Z0-9-]*)/)
      if (!tagMatch) continue
      const tag = tagMatch[1].toLowerCase()
      if (tok[1] === '!' || tag === 'meta' || tag === 'link' || tag === 'input' || tag === 'base') continue
      if (SKIP_REGIONS.has(tag)) {
        const close = html.indexOf('</' + tag + '>', m.index)
        if (close !== -1) tokenRe.lastIndex = close + tag.length + 3
        continue
      }
      if (tag === 'pre') { inPre = true; preBuf = []; flush(); continue }
      if (tag === 'br') { out.push('\n'); continue }
      if (tag === 'hr') { flush(); out.push('---'); flush(); continue }
      if (tag === 'img') {
        const src = attrValue(tok, 'src')
        if (src) out.push('![' + (attrValue(tok, 'alt') || '') + '](' + src + ')')
        continue
      }
      if (HEADING_TAGS.has(tag)) { flush(); out.push('#'.repeat(Number(tag[1])) + ' '); continue }
      if (tag === 'p') { flush(); continue }
      if (tag === 'ul' || tag === 'ol') { listStack.push({ ordered: tag === 'ol' }); liIndex = 0; flush(); continue }
      if (tag === 'li') {
        flush()
        const indent = '  '.repeat(Math.max(0, listStack.length - 1))
        const top = listStack[listStack.length - 1]
        if (top && top.ordered) { liIndex += 1; out.push(indent + liIndex + '. ') }
        else out.push(indent + '- ')
        continue
      }
      if (tag === 'blockquote') { quoteDepth += 1; flush(); continue }
      if (tag === 'a') {
        const href = attrValue(tok, 'href')
        if (href && !/^(javascript:|#|mailto:|tel:|data:)/i.test(href)) {
          linkHref = href
          linkText = ''
          addLink(href, '')
        }
        continue
      }
      if (tag === 'strong' || tag === 'b') { out.push('**'); continue }
      if (tag === 'em' || tag === 'i') { out.push('*'); continue }
      if (tag === 'code') { out.push('`'); continue }
      if (tag === 'del') { out.push('~~'); continue }
      continue
    }
    // text run
    const text = decodeEntities(tok).replace(/\s+/g, ' ')
    if (!text.trim()) continue
    if (inPre) { preBuf.push(tok); continue }
    if (quoteDepth > 0) out.push('> ' + text)
    else out.push(text)
    if (linkHref) linkText += text
  }
  closeLink()
  let result = out.join('')
  result = result.replace(/[ \t]+\n/g, '\n')
  result = result.replace(/\n{3,}/g, '\n\n')
  return result.trim()
}

function htmlToText(markdown) {
  return markdown
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/^\s{0,3}#{1,6}\s+/gm, '')
    .replace(/^\s{0,3}>\s?/gm, '')
    .replace(/^(\s*)(?:[-*]|\d+\.)\s+/gm, '$1')
    .replace(/^\s{0,3}```[\s\S]*?```$/gm, '')
    .replace(/\*\*/g, '')
    .replace(/(^|\s)\*(\S)/g, '$1$2')
    .replace(/(\S)\*(?=\s|$)/g, '$1')
    .replace(/~~/g, '')
    .replace(/`/g, '')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim()
}

// ── link extraction ────────────────────────────────────────────────────────

function extractLinks(html, baseUrl) {
  const out = []
  const seen = new Set()
  const tokenRe = /<!--[\s\S]*?-->|<[^>]*>|[^<]+/g
  let m
  let href = null
  let text = ''
  while ((m = tokenRe.exec(html)) !== null) {
    const tok = m[0]
    if (tok.startsWith('<!--')) continue
    if (tok[0] === '<') {
      if (tok[1] === '/') {
        const tag = tok.slice(2, -1).trim().toLowerCase()
        if (tag === 'a' && href) {
          const url = resolveUrl(href, baseUrl)
          if (url && !seen.has(url)) {
            seen.add(url)
            out.push({ text: decodeEntities(text).replace(/\s+/g, ' ').trim().slice(0, 200), href: url })
          }
          href = null
          text = ''
        }
        continue
      }
      const tagMatch = tok.slice(1).match(/^([a-zA-Z][a-zA-Z0-9-]*)/)
      if (!tagMatch) continue
      if (tagMatch[1].toLowerCase() === 'a') {
        href = attrValue(tok, 'href') || null
        text = ''
      }
      continue
    }
    if (href) text += tok
  }
  return out
}

// ── result rendering (the model sees this, so render the FULL result) ──────

function renderResult(value) {
  const lines = []
  lines.push('URL: ' + value.url)
  lines.push('HTTP: ' + value.statusCode + (value.contentType ? '  (' + value.contentType + ')' : ''))
  if (value.title) lines.push('Title: ' + value.title)
  if (value.error) lines.push('Error: ' + value.error)
  if (value.truncated) lines.push('[truncated: output capped]')
  if (value.content) {
    lines.push('')
    lines.push(value.mode === 'text' ? '── 正文 ──' : '── 正文 (Markdown) ──')
    lines.push(value.content)
  }
  if (Array.isArray(value.links) && value.links.length) {
    lines.push('')
    lines.push('── 链接 (' + value.links.length + ') ──')
    value.links.forEach((l, i) => lines.push((i + 1) + '. ' + (l.text || '(no text)') + '  ' + l.href))
  }
  return lines.join('\n')
}

// ── plugin ─────────────────────────────────────────────────────────────────

export function apply(ctx, config) {
  const cfg = { ...DEFAULT_CONFIG, ...(config || {}) }

  const scrape = async (urlStr, mode, signal) => {
    const fetched = await fetchWithGuards(urlStr, cfg, signal)
    const isHtml = /html/i.test(fetched.contentType)
    const html = fetched.text
    let content = ''
    let links = []
    if (mode === 'links') {
      links = extractLinks(html, fetched.url)
    } else if (mode === 'text') {
      content = htmlToText(htmlToMarkdown(extractMainHtml(html), fetched.url))
    } else if (mode === 'full') {
      content = htmlToMarkdown(html, fetched.url)
      links = extractLinks(html, fetched.url)
    } else {
      content = htmlToMarkdown(extractMainHtml(html), fetched.url)
      links = extractLinks(html, fetched.url)
    }
    const capped = content.length > cfg.maxOutputChars
    if (capped) content = content.slice(0, cfg.maxOutputChars) + '\n…[truncated]'
    if (links.length > 300) links = links.slice(0, 300)
    return {
      url: fetched.url,
      statusCode: fetched.statusCode,
      contentType: fetched.contentType,
      title: isHtml ? extractTitle(html) : '',
      mode,
      content,
      links,
      truncated: fetched.truncated || capped,
    }
  }

  // The ctx.web fetch provider: normalized seam result so the standard web
  // seam (web_fetch tool when enabled) can reuse the same guarded fetcher.
  const web = ctx.get('web')
  if (web && typeof web.registerFetchProvider === 'function') {
    try {
      web.registerFetchProvider({
        id: 'dsh-webscrape',
        available: () => true,
        fetch: async (request, signal) => {
          const r = await fetchWithGuards(request.url, cfg, signal)
          const kind = /html/i.test(r.contentType) ? 'html' : 'text'
          return { url: r.url, statusCode: r.statusCode, body: { kind, content: r.text }, truncated: r.truncated }
        },
      })
    } catch (err) {
      console.error('[dsh-webscrape] failed to register fetch provider:', err && err.message ? err.message : err)
    }
  }

  ctx.tools.register(defineTool({
    name: 'web_scrape',
    description: 'Fetch a web page and extract readable content plus its links. Use it when you need the full content of a specific URL (for example a page found by web_search). Returns the final URL, HTTP status, page title, the main content as Markdown (or plain text), and a list of links with anchor text. Blocks private/loopback addresses (SSRF guard) and caps response size.',
    parameters: {
      url: { type: 'string', required: true, description: 'The HTTP(S) URL to fetch.' },
      mode: {
        type: 'string',
        enum: ['auto', 'full', 'text', 'links'],
        description: 'auto = main content as Markdown plus links (default); full = whole page as Markdown plus links; text = main content as plain text; links = link list only.',
      },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          url: { type: 'string' },
          statusCode: { type: 'number' },
          contentType: { type: 'string' },
          title: { type: 'string' },
          mode: { type: 'string' },
          content: { type: 'string' },
          links: { type: 'array', items: { type: 'object', additionalProperties: false, properties: { text: { type: 'string' }, href: { type: 'string' } } } },
          truncated: { type: 'boolean' },
          error: { type: 'string' },
        },
      },
      render: (args, value) => [{ type: 'text', text: renderResult(value) }],
    },
    timeoutMs: Math.min(cfg.timeoutMs + 15000, 120000),
    async execute(args, exec) {
      const url = String(args.url || '').trim()
      if (!url) throw new Error('url is required')
      const mode = ['full', 'text', 'links'].includes(args.mode) ? args.mode : 'auto'
      const result = await scrape(url, mode, exec.signal)
      if (result.statusCode >= 400 && !result.error) result.error = 'HTTP ' + result.statusCode
      return result
    },
  }))
}
