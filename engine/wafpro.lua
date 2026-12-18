-- +-------------------------------------------------------------------
-- | WAF Pro — standalone engine
-- +-------------------------------------------------------------------
-- | Dependency-free on purpose: no cjson, no ffi, no resty. This nginx is
-- | plain + lua_nginx_module, and the cjson.so on these boxes was compiled
-- | by the free WAF's installer — depending on it would silently require a
-- | plugin we are built to work without.
-- |
-- | So the panel compiles everything down to formats plain Lua can read:
-- |   rule/config.txt   key=value globals
-- |   rule/sites.txt    per-site switches, one line each
-- |   rule/domains.txt  host -> site name (panel site names are not hosts)
-- |   rule/r_*.txt      one regex per line
-- |   rule/*.bin        packed sorted IPv4 ranges (8B/range), binary-searched
-- |   rule/*.bin6       packed sorted IPv6 ranges (32B/range), same idea
-- |   rule/version      bumped on every change -> workers resync, no reload
-- +-------------------------------------------------------------------
local _M = { _VERSION = '2.2.4' }

local RULE_DIR = '/www/server/wafpro/rule/'
local LOG_DIR = '/www/wwwlogs/wafpro/'

local floor = math.floor
local byte = string.byte
local char = string.char
local fmt = string.format
local concat = table.concat

local state = { version = -1 }

-- semantic detectors (detect.lua); the engine runs without them if missing
local has_detect, detect = pcall(require, 'detect')
if not has_detect then detect = nil end

-- CC counting skips these: a page pulls dozens of them and they are not the
-- attack surface. Matches btwaf's default static exemption.
local STATIC_EXT = {
    js=true, css=true, png=true, jpg=true, jpeg=true, gif=true, webp=true,
    svg=true, ico=true, woff=true, woff2=true, ttf=true, eot=true, mp4=true,
    webm=true, mp3=true, pdf=true, map=true, avif=true, mjs=true,
}
local function is_static(uri)
    local ext = uri:match('%.([%w]+)$')
    return ext ~= nil and STATIC_EXT[ext:lower()] == true
end

-- ---------------- io helpers ----------------

local function read_all(path)
    local f = io.open(path, 'rb')
    if not f then return nil end
    local d = f:read('*a')
    f:close()
    return d
end

local function read_lines(path)
    local d = read_all(path)
    if not d then return {} end
    local t = {}
    for line in d:gmatch('[^\r\n]+') do
        if line ~= '' and line:sub(1, 1) ~= '#' then t[#t + 1] = line end
    end
    return t
end

-- ---------------- ip ----------------

local function ip2int(ip)
    if not ip then return nil end
    local a, b, c, d = ip:match('^(%d+)%.(%d+)%.(%d+)%.(%d+)$')
    if not a then return nil end
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
    return a * 16777216 + b * 65536 + c * 256 + d
end
_M.ip2int = ip2int

-- "a:b::c" -> 16-byte big-endian string, or nil. Kept as a string because
-- LuaJIT compares strings bytewise (memcmp), which is exactly numeric order
-- for fixed-width big-endian values — no bignum needed for 128 bits.
local function hexwords(s)
    local t = {}
    if s == '' then return t end
    for w in (s .. ':'):gmatch('([^:]*):') do
        if not w:match('^%x%x?%x?%x?$') then return nil end
        t[#t + 1] = tonumber(w, 16)
    end
    return t
end

local function ip6bin(ip)
    if not ip or not ip:find(':', 1, true) then return nil end
    ip = ip:gsub('%%.*$', '')                 -- drop a zone id (fe80::1%eth0)
    -- trailing dotted quad (::ffff:1.2.3.4) -> two hex words
    local head, v4 = ip:match('^(.*:)(%d+%.%d+%.%d+%.%d+)$')
    if v4 then
        local n = ip2int(v4)
        if not n then return nil end
        ip = head .. fmt('%x:%x', floor(n / 65536), n % 65536)
    end
    local parts
    local l, r = ip:match('^(.-)::(.*)$')
    if l then
        local a, b = hexwords(l), hexwords(r)
        if not a or not b then return nil end
        local fill = 8 - #a - #b
        if fill < 1 then return nil end
        parts = a
        for _ = 1, fill do parts[#parts + 1] = 0 end
        for i = 1, #b do parts[#parts + 1] = b[i] end
    else
        parts = hexwords(ip)
        if not parts or #parts ~= 8 then return nil end
    end
    local out = {}
    for i = 1, 8 do out[i] = char(floor(parts[i] / 256), parts[i] % 256) end
    return concat(out)
end
_M.ip6bin = ip6bin

-- Canonical text for a 16-byte address, matching Python's ipaddress str()
-- (lowercase, no leading zeros, longest run of 2+ zero words as '::').
-- Bans, logs and the panel all key on this, so two spellings of one address
-- cannot dodge a ban.
local function ip6text(bin)
    local w = {}
    for i = 0, 7 do
        local a, b = byte(bin, i * 2 + 1, i * 2 + 2)
        w[i + 1] = a * 256 + b
    end
    local best, best_len, cur, cur_len = 0, 0, 0, 0
    for i = 1, 8 do
        if w[i] == 0 then
            if cur_len == 0 then cur = i end
            cur_len = cur_len + 1
            if cur_len > best_len then best, best_len = cur, cur_len end
        else
            cur_len = 0
        end
    end
    local hex = {}
    for i = 1, 8 do hex[i] = fmt('%x', w[i]) end
    if best_len < 2 then return concat(hex, ':') end
    local left = concat(hex, ':', 1, best - 1)
    local right = (best + best_len <= 8) and concat(hex, ':', best + best_len, 8) or ''
    return left .. '::' .. right
end
_M.ip6text = ip6text

local V4_MAPPED = string.rep('\0', 10) .. '\255\255'

-- Any textual address -> (kind, numeric key, canonical text).
--   kind 4: key is a number;  kind 6: key is a 16-byte string.
-- IPv4-mapped IPv6 collapses to plain IPv4 so the v4 lists still apply.
local function parse_ip(s)
    if not s or s == '' then return nil end
    local n = ip2int(s)
    if n then return 4, n, s end
    local b = ip6bin(s)
    if not b then return nil end
    if b:sub(1, 12) == V4_MAPPED then
        local a, c, d, e = byte(b, 13, 16)
        local v4 = a * 16777216 + c * 65536 + d * 256 + e
        return 4, v4, fmt('%d.%d.%d.%d', a, c, d, e)
    end
    return 6, b, ip6text(b)
end
_M.parse_ip = parse_ip

local function be32(buf, off)
    local a, b, c, d = byte(buf, off + 1, off + 4)
    return a * 16777216 + b * 65536 + c * 256 + d
end

-- buf: sorted, non-overlapping [start,end] pairs -> binary search
local function in_ranges(buf, ip)
    if not buf or #buf < 8 then return false end
    local lo, hi = 0, floor(#buf / 8) - 1
    while lo <= hi do
        local mid = floor((lo + hi) / 2)
        local off = mid * 8
        if ip < be32(buf, off) then
            hi = mid - 1
        elseif ip > be32(buf, off + 4) then
            lo = mid + 1
        else
            return true
        end
    end
    return false
end
_M.in_ranges = in_ranges

-- Same search over 32-byte [start16,end16] records.
local function in_ranges6(buf, ip)
    if not buf or #buf < 32 then return false end
    local lo, hi = 0, floor(#buf / 32) - 1
    while lo <= hi do
        local mid = floor((lo + hi) / 2)
        local off = mid * 32
        if ip < buf:sub(off + 1, off + 16) then
            hi = mid - 1
        elseif ip > buf:sub(off + 17, off + 32) then
            lo = mid + 1
        else
            return true
        end
    end
    return false
end
_M.in_ranges6 = in_ranges6

-- One lookup for "is the client in list X", whatever its family.
-- set = { v4 = <bin>, v6 = <bin6> }
local function in_set(set, c)
    if not set then return false end
    if c.kind == 4 then return in_ranges(set.v4, c.key) end
    return in_ranges6(set.v6, c.key)
end

-- ---------------- config loading ----------------

local function parse_kv(path)
    local t = {}
    for _, line in ipairs(read_lines(path)) do
        local k, v = line:match('^([^=]+)=(.*)$')
        if k then
            if v == 'true' then v = true
            elseif v == 'false' then v = false
            elseif tonumber(v) then v = tonumber(v) end
            t[k] = v
        end
    end
    return t
end

-- Split on a single-char separator, keeping empty fields.
-- Not gmatch('[^|]*'): that pattern also matches the empty string between
-- every field, so "a|b" yields {"a","","b",""} and every index shifts — which
-- silently made each site's switches read from the wrong column.
local function split(s, sep)
    local out = {}
    local start = 1
    while true do
        local i = s:find(sep, start, true)
        if not i then
            out[#out + 1] = s:sub(start)
            return out
        end
        out[#out + 1] = s:sub(start, i - 1)
        start = i + 1
    end
end

-- "a, b ,c" -> set{a=true,b=true,c=true}, lowercased
local function parse_set(line)
    local t = {}
    if not line or line == '' then return t end
    for _, v in ipairs(split(line, ',')) do
        v = v:gsub('^%s+', ''):gsub('%s+$', ''):lower()
        if v ~= '' then t[v] = true end
    end
    return t
end

-- "a, b" -> {"a","b"}, lowercased, order kept
local function split_clean(line)
    local out = {}
    if not line or line == '' then return out end
    for _, v in ipairs(split(line, ',')) do
        v = v:gsub('^%s+', ''):gsub('%s+$', ''):lower()
        if v ~= '' then out[#out + 1] = v end
    end
    return out
end

-- One site per line: name<TAB>key=value<TAB>key=value...
--
-- Named fields, not columns: the old positional format silently shifted
-- every switch one column the day a field was added, and nothing noticed.
-- Values never contain a tab (the panel strips them).
local SITE_NUM = { cc_limit = 120, cc_cycle = 60, cc_block = 600, crawl_limit = 30,
                   wait_limit = 200, body_max = 0, retry = 0, retry_cycle = 0, retry_time = 0,
                   cc_ipmax = 10000, wait_users = 50, wait_time = 10 }
local SITE_SET = { deny_ext = true, upload_ext = true }
local SITE_LIST = { php_path = true, cdn_headers = true }
local SITE_STR = { cc_mode = 'block', cc_key = 'ip', cc_verify = 'js', enc_text = '', wait_text = '',
                   spider_off = '', cc_country = '', cv = '', rx = '' }

-- "Name=status,Name=status" -> { Name = status }
local function parse_spider_off(v)
    local t = {}
    for name, code in (v or ''):gmatch('([^,=]+)=(%d+)') do t[name] = tonumber(code) end
    return t
end

local function parse_sites(path)
    local t = {}
    for _, line in ipairs(read_lines(path)) do
        local f = split(line, '\t')
        local name = f[1]
        if name and name ~= '' then
            local sc = { name = name }
            for k, v in pairs(SITE_NUM) do sc[k] = v end
            for k, v in pairs(SITE_STR) do sc[k] = v end
            for k in pairs(SITE_SET) do sc[k] = {} end
            for k in pairs(SITE_LIST) do sc[k] = {} end
            for i = 2, #f do
                local k, v = f[i]:match('^([%w_]+)=(.*)$')
                if k then
                    -- parsed once here, not per request
                    if SITE_NUM[k] then sc[k] = tonumber(v) or SITE_NUM[k]
                    elseif SITE_SET[k] then sc[k] = parse_set(v)
                    elseif SITE_LIST[k] then sc[k] = split_clean(v)
                    elseif SITE_STR[k] then sc[k] = v
                    else sc[k] = (v == '1') end
                end
            end
            sc.spider_map = parse_spider_off(sc.spider_off)
            -- CC regional verification ranges, packed per site by the panel
            if sc.cv ~= '' then
                sc.cvset = { v4 = read_all(RULE_DIR .. sc.cv), v6 = read_all(RULE_DIR .. sc.cv .. '6') }
            end
            -- rule sets with rules switched off for this site: its own copy
            if sc.rx ~= '' then
                sc.rxs = {}
                for set in sc.rx:gmatch('[^,]+') do
                    sc.rxs[set] = read_lines(RULE_DIR .. 'r_' .. set .. '@' .. name .. '.txt')
                end
            end
            t[name] = sc
        end
    end
    return t
end

-- name|user-agent regex per line (Spider pond)
local function parse_spiders(path)
    local t = {}
    for _, line in ipairs(read_lines(path)) do
        local n, rx = line:match('^([^|]+)|(.+)$')
        if n then t[#t + 1] = { name = n, rx = rx } end
    end
    return t
end

-- Per-site lists, one entry per line: type|site|a|b|c   ('|' and '%' in
-- values are percent-encoded by the panel).
--   dpath|site|regex                      forbidden URL
--   leech|site|exts|domains|allow_empty   anti-hotlink
--   purl|site|path_regex|param|value      protected URL (needs ?param=value)
--   api|site|path_regex|methods|per_min   API defense
--   repl|site|from|to                     response content replace
local function pdec(v)
    return (v or ''):gsub('%%7C', '|'):gsub('%%09', '\t'):gsub('%%25', '%%')
end
local function parse_site_rules(path)
    local out = {}
    for _, line in ipairs(read_lines(path)) do
        local f = split(line, '|')
        local typ, site = f[1], f[2]
        if typ and site and site ~= '' then
            local s = out[site]
            if not s then
                s = { dpath = {}, leech = {}, purl = {}, api = {}, repl = {},
                      ucc = {}, uverify = {}, vwhite = {}, umethod = {}, ufilter = {} }
                out[site] = s
            end
            if typ == 'dpath' then
                s.dpath[#s.dpath + 1] = pdec(f[3])
            elseif typ == 'leech' then
                s.leech[#s.leech + 1] = { exts = parse_set(pdec(f[3])),
                                          domains = split_clean(pdec(f[4])),
                                          allow_empty = f[5] == '1' }
            elseif typ == 'purl' then
                s.purl[#s.purl + 1] = { path = pdec(f[3]), param = pdec(f[4]), value = pdec(f[5]) }
            elseif typ == 'api' then
                s.api[#s.api + 1] = { id = #s.api + 1, path = pdec(f[3]),
                                      methods = parse_set(pdec(f[4])),
                                      per_min = tonumber(f[5]) or 0 }
            elseif typ == 'repl' then
                local from = pdec(f[3])
                if from ~= '' then s.repl[#s.repl + 1] = { from = from, to = pdec(f[4]) } end
            elseif typ == 'ucc' then          -- URL CC defense: path|limit|cycle
                s.ucc[#s.ucc + 1] = { id = #s.ucc + 1, path = pdec(f[3]),
                                      limit = tonumber(f[4]) or 30, cycle = tonumber(f[5]) or 60 }
            elseif typ == 'uverify' then      -- URL enhancement mode: path
                s.uverify[#s.uverify + 1] = pdec(f[3])
            elseif typ == 'vwhite' then       -- machine verification whitelist: path
                s.vwhite[#s.vwhite + 1] = pdec(f[3])
            elseif typ == 'umethod' then      -- URL request type: path|allow/refuse|methods
                s.umethod[#s.umethod + 1] = { path = pdec(f[3]), allow = f[4] == 'allow',
                                              methods = parse_set(pdec(f[5])) }
            elseif typ == 'ufilter' then      -- URL filter: path|value regex
                s.ufilter[#s.ufilter + 1] = { path = pdec(f[3]), rule = pdec(f[4]) }
            end
        end
    end
    return out
end

-- host|site per line. "*.example.com" entries are suffix matches.
--
-- The panel's site name is NOT always a host: Node/Python/Go projects are
-- named after the project ("market", "server") and every site can carry
-- extra domains. Keying the lookup on the raw Host header used to leave all
-- of those completely unprotected.
local function parse_domains(path)
    local exact, wild = {}, {}
    for _, line in ipairs(read_lines(path)) do
        local h, site = line:match('^([^|]+)|(.+)$')
        if h then
            h = h:lower()
            if h:sub(1, 2) == '*.' then
                wild[#wild + 1] = { suffix = h:sub(2), site = site }
            else
                exact[h] = site
            end
        end
    end
    -- longest suffix first, so a.b.example.com beats example.com
    table.sort(wild, function(a, b) return #a.suffix > #b.suffix end)
    return exact, wild
end

-- The same file, inverted: site -> its own hosts. Anti-leech always trusts
-- a site's own domains as referers.
local function parse_site_domains(path)
    local t = {}
    for _, line in ipairs(read_lines(path)) do
        local h, site = line:match('^([^|]+)|(.+)$')
        if h then
            local l = t[site]
            if not l then l = {}; t[site] = l end
            l[#l + 1] = h:lower()
        end
    end
    return t
end

-- id|site|type|status|open
-- A rule covering several sites has one line per site; they share the
-- ranges and the optional response page (<id>.html), read once.
-- <id>.bin6 holds the rule's IPv6 ranges; it is missing when the panel has
-- no IPv6 country data yet, and then IPv6 visitors are left alone by it.
local function parse_region(path)
    local rules, by_site, bins, bins6, pages = {}, {}, {}, {}, {}
    for _, line in ipairs(read_lines(path)) do
        local id, site, typ, status, open = line:match('^([^|]*)|([^|]*)|([^|]*)|([^|]*)|([^|]*)$')
        if id and open == '1' then
            if bins[id] == nil then
                bins[id] = read_all(RULE_DIR .. id .. '.bin') or false
                local b6 = read_all(RULE_DIR .. id .. '.bin6')
                bins6[id] = (b6 and #b6 >= 32) and b6 or false
                pages[id] = read_all(RULE_DIR .. id .. '.html') or false
            end
            local buf = bins[id]
            if buf then
                local r = { id = id, site = site, typ = typ, page = pages[id] or nil,
                            status = tonumber(status) or 444, ranges = buf,
                            ranges6 = bins6[id] or nil }
                rules[#rules + 1] = r
                local b = by_site[site]
                if not b then b = {}; by_site[site] = b end
                b[#b + 1] = r
            end
        end
    end
    return rules, by_site
end

-- Custom rules. A rule spans several lines:
--   R|id|site|action|status|open      one rule header
--   C|field|op|extra|value            one AND-condition (repeats)
-- extra carries the parameter/header name, or a bin filename for ip/country.
-- Value's '|' is percent-encoded by the panel so it survives the split.
local function url_decode_pipe(v)
    return (v or ''):gsub('%%7C', '|'):gsub('%%25', '%%')
end
local function parse_custom(path)
    local rules, by_site, cur = {}, {}, nil
    for _, line in ipairs(read_lines(path)) do
        local f = split(line, '|')
        if f[1] == 'R' and f[2] and f[2] ~= '' then
            cur = { id = f[2], site = f[3], action = f[4],
                    status = tonumber(f[5]) or 403, open = f[6] == '1', conds = {} }
            if cur.open then
                rules[#rules + 1] = cur
                local b = by_site[cur.site]
                if not b then b = {}; by_site[cur.site] = b end
                b[#b + 1] = cur
            end
        elseif f[1] == 'C' and cur then
            -- f6: OR-group; conditions in one group are ANDed (2.1 had one group)
            local c = { field = f[2], op = f[3], extra = url_decode_pipe(f[4]),
                        value = url_decode_pipe(f[5] or ''), group = tonumber(f[6]) or 0 }
            if c.field == 'ip' or c.field == 'country' then
                -- extra = bin filename; ip conditions may also carry v6 ranges
                c.set = { v4 = read_all(RULE_DIR .. c.extra),
                          v6 = read_all(RULE_DIR .. c.extra .. '6') }
            end
            cur.conds[#cur.conds + 1] = c
        end
    end
    return rules, by_site
end

-- traffic limit: id|site|url|dim|rate|action|status|open
-- url is a regex, dim is 'ip' or 'ipua', action is 'status' or 'block'
local function parse_traffic(path)
    local rules, by_site = {}, {}
    for _, line in ipairs(read_lines(path)) do
        local f = split(line, '|')
        if f[1] and f[1] ~= '' and f[8] == '1' then
            -- 2.2 adds: f9 window seconds, f10 max requests in the window,
            -- f11 what 'content' returns (html|json|444)
            local r = { id = f[1], site = f[2], url = f[3], dim = f[4],
                        rate = tonumber(f[5]) or 10, action = f[6],
                        status = tonumber(f[7]) or 503,
                        win = tonumber(f[9]) or 0, winmax = tonumber(f[10]) or 0,
                        ret = f[11] or 'html' }
            rules[#rules + 1] = r
            local b = by_site[f[2]]
            if not b then b = {}; by_site[f[2]] = b end
            b[#b + 1] = r
        end
    end
    return rules, by_site
end

-- header|limit per line
local function parse_hdr_limits(path)
    local t = {}
    for _, line in ipairs(read_lines(path)) do
        local f = split(line, '|')
        local n = tonumber(f[2])
        if f[1] and f[1] ~= '' and n then t[#t + 1] = { h = f[1]:lower(), max = n } end
    end
    return t
end

-- ip|unix-time per line: lift bans that STARTED before that moment. A bare
-- "ip" kept forever (the old format) re-lifted every later ban of the same
-- address on each settings save.
local function parse_unban(path)
    local t = {}
    for _, line in ipairs(read_lines(path)) do
        local ip, ts = line:match('^([^|]+)|(%d+)$')
        if ip then t[#t + 1] = { ip = ip, ts = tonumber(ts) } end
    end
    return t
end

local function ipset(name)
    return { v4 = read_all(RULE_DIR .. name .. '.bin'),
             v6 = read_all(RULE_DIR .. name .. '.bin6') }
end

-- Global module switches gate the per-site ones: a protection runs only when
-- it is on globally AND for the site (the stock WAF's rule). A few globals
-- work the other way and switch a protection on for every site at once.
-- Folded in here, once per reload, so requests pay nothing for it.
local GATED = { get = 'm_get', post = 'm_post', cookie = 'm_cookie', ua = 'm_ua', scan = 'm_scan',
                cc_open = 'm_cc', nday = 'm_nday', php_guard = 'm_php2shell', fake_spider = 'm_spider' }
local function apply_globals(sites, cfg)
    for _, sc in pairs(sites) do
        for field, sw in pairs(GATED) do
            if cfg[sw] == false then sc[field] = false end
        end
        if cfg.browser_all == true then sc.browser = true end
        if cfg.form_all == true then sc.form_strict = true end
        -- malicious upload / download defense switches (global, then the site's)
        if cfg.m_upload == false or sc.upload == false then sc.upload_ext = {} end
        if cfg.m_download == false then sc.download = false end
        if sc.download == false then sc.deny_ext = {} end
        if sc.body_max <= 0 and cfg.http_all == true then sc.body_max = tonumber(cfg.body_max_all) or 0 end
    end
end

-- "*" holds the global lists (content replace, API defense...): they apply
-- to every site, ahead of the site's own entries.
local function merge_global_rules(rules)
    local g = rules['*']
    if not g then return rules end
    for site, s in pairs(rules) do
        if site ~= '*' then
            for kind, list in pairs(g) do
                local merged = {}
                for i = 1, #list do merged[#merged + 1] = list[i] end
                for i = 1, #s[kind] do merged[#merged + 1] = s[kind][i] end
                s[kind] = merged
            end
        end
    end
    return rules
end

function _M.load()
    local cfg = parse_kv(RULE_DIR .. 'config.txt')
    local region, region_by_site = parse_region(RULE_DIR .. 'region.txt')
    local traffic, traffic_by_site = parse_traffic(RULE_DIR .. 'traffic.txt')
    local custom, custom_by_site = parse_custom(RULE_DIR .. 'custom.txt')
    local dom_exact, dom_wild = parse_domains(RULE_DIR .. 'domains.txt')
    state = {
        version = tonumber(read_all(RULE_DIR .. 'version') or '') or 0,
        cfg = cfg,
        sites = (function()
            local t = parse_sites(RULE_DIR .. 'sites.txt')
            apply_globals(t, cfg)
            return t
        end)(),
        dom_exact = dom_exact,
        dom_wild = dom_wild,
        region = region,
        region_by_site = region_by_site,
        traffic = traffic,
        traffic_by_site = traffic_by_site,
        custom = custom,
        custom_by_site = custom_by_site,
        lan = ipset('lan'),
        -- this server's own addresses: SSR apps (Nuxt/Next) call their own
        -- public hostname from here, and banning that is what took dynamic
        -- pages down with 503s
        self_ip = ipset('self'),
        ip_white = ipset('ip_white'),
        ip_black = ipset('ip_black'),
        r_get = read_lines(RULE_DIR .. 'r_get.txt'),
        r_post = read_lines(RULE_DIR .. 'r_post.txt'),
        r_cookie = read_lines(RULE_DIR .. 'r_cookie.txt'),
        r_ua = read_lines(RULE_DIR .. 'r_ua.txt'),
        r_scan = read_lines(RULE_DIR .. 'r_scan.txt'),
        r_nday = read_lines(RULE_DIR .. 'r_nday.txt'),
        scan_black = parse_kv(RULE_DIR .. 'scan_black.txt'),
        spiders = parse_spiders(RULE_DIR .. 'spiders.txt'),
        url_white = read_lines(RULE_DIR .. 'url_white.txt'),
        url_black = read_lines(RULE_DIR .. 'url_black.txt'),
        url_keyword = read_lines(RULE_DIR .. 'url_keyword.txt'),
        site_rules = merge_global_rules(parse_site_rules(RULE_DIR .. 'site_rules.txt')),
        site_domains = parse_site_domains(RULE_DIR .. 'domains.txt'),
        secret = (read_lines(RULE_DIR .. 'secret.txt'))[1] or 'wafpro',
        block_html = read_all(RULE_DIR .. 'block.html'),
        limit_html = read_all(RULE_DIR .. 'limit.html'),
        limit_json = read_all(RULE_DIR .. 'limit.json'),
        challenge_html = read_all(RULE_DIR .. 'challenge.html'),
        ua_white = read_lines(RULE_DIR .. 'ua_white.txt'),
        ua_black = read_lines(RULE_DIR .. 'ua_black.txt'),
        sensitive = read_lines(RULE_DIR .. 'sensitive.txt'),
        methods = parse_set(cfg.methods),
        hdr_limits = parse_hdr_limits(RULE_DIR .. 'hdr_limits.txt'),
        spider = ipset('spider'),
        spider_ua = (read_lines(RULE_DIR .. 'spider_ua.txt'))[1],
        mal = ipset('malicious'),
        idc = ipset('idc'),
        cf = ipset('cloudflare'),
        crawl_ua = (read_lines(RULE_DIR .. 'crawl_ua.txt'))[1],
        wait_html = read_all(RULE_DIR .. 'waiting.html'),
        unban = parse_unban(RULE_DIR .. 'unban.txt'),
        test_token = (read_lines(RULE_DIR .. 'test_token.txt'))[1],
    }
end

-- Workers report what they actually run, so the panel can tell "saved" from
-- "enforced". rule/ is root-owned (workers run as www), so this goes to the
-- log dir. Written on every resync that changes something, plus a heartbeat.
local last_beat = 0
local function heartbeat(force)
    local now = ngx.time()
    if not force and now - last_beat < 30 then return end
    last_beat = now
    local f = io.open(LOG_DIR .. 'engine.status', 'w')
    if f then
        f:write(fmt('%d|%d|%s\n', state.version or -1, now, _M._VERSION))
        f:close()
    end
end

-- The panel bumps rule/version on every change; workers poll it. This is why
-- saving a setting here does not need an nginx reload.
function _M.refresh()
    local ver = tonumber(read_all(RULE_DIR .. 'version') or '')
    if not ver or ver == state.version then
        heartbeat(false)
        return
    end
    _M.load()
    -- A ban lives in the shared dict, which the panel cannot touch. So "unban"
    -- is a list the panel writes; each worker drops those keys from its dict
    -- on the next resync. Runs in the worker timer only — ngx.shared is not
    -- usable from every phase load() may be called in.
    local blocked = ngx.shared.wafpro_block
    if blocked then
        for _, u in ipairs(state.unban) do
            local started = blocked:get(u.ip)
            if started and (tonumber(started) or 0) <= u.ts then blocked:delete(u.ip) end
        end
    end
    heartbeat(true)
end

-- ---------------- logging ----------------

local function esc(s)
    if not s then return '' end
    return tostring(s):gsub('\\', '\\\\'):gsub('"', '\\"'):gsub('[%c]', ' ')
end

-- A banned client keeps hammering; logging every one of those requests turns
-- a flood into a disk-write storm. Repeat hits of these rules are logged at
-- most once per IP per window.
local QUIET_RULES = { ['banned'] = true, ['cc-blocked'] = true, ['ip-black'] = true,
                      ['malicious-ip'] = true, ['challenge'] = true }

local function log_block(ip, site, rule, payload, status)
    if state.cfg and state.cfg.log == false then return end
    if QUIET_RULES[rule] then
        local dict = ngx.shared.wafpro_cc
        if dict then
            local ok = dict:add('q:' .. rule .. ':' .. ip, 1, 10)
            if not ok then return end
        end
    end
    local day = os.date('%Y-%m-%d')
    local f = io.open(LOG_DIR .. day .. '.log', 'a')
    if not f then return end
    -- hand-rolled json: no cjson dependency (see header)
    f:write(fmt('{"time":%d,"ip":"%s","site":"%s","rule":"%s","method":"%s",' ..
                '"uri":"%s","ua":"%s","payload":"%s","rx":"%s","status":%d}\n',
        os.time(), esc(ip), esc(site), esc(rule),
        esc(ngx.var.request_method), esc(ngx.var.request_uri),
        esc(ngx.var.http_user_agent), esc((payload or ''):sub(1, 200)),
        esc((ngx.ctx.wafpro_rx or ''):sub(1, 300)), status))
    f:close()
end

-- Rule hit record (Blockade > Rule hit record): every custom-rule match,
-- whether it let the request through or stopped it. rulehit_type picks
-- which of the two get written; the panel trims the file to the newest rows.
local function log_hit(ip, site, id, act)
    local want = (state.cfg or {}).rulehit_type or 'all'
    if want == 'none' or (want ~= 'all' and want ~= act) then return end
    -- one row per IP and rule every 30s: an allow rule on a busy path
    -- would otherwise write a line per request
    local dict = ngx.shared.wafpro_cc
    if dict and not dict:add('h:' .. id .. ':' .. ip, 1, 30) then return end
    local f = io.open(LOG_DIR .. 'rulehit.log', 'a')
    if not f then return end
    f:write(fmt('{"time":%d,"ip":"%s","site":"%s","id":"%s","act":"%s","method":"%s","uri":"%s","ua":"%s"}\n',
        os.time(), esc(ip), esc(site), esc(id), act, esc(ngx.var.request_method),
        esc((ngx.var.request_uri or ''):sub(1, 300)), esc((ngx.var.http_user_agent or ''):sub(1, 200))))
    f:close()
end

-- Put an IP in the ban dict. The value is the moment the ban started (so a
-- later unban can tell old bans from new ones); the TTL is its length.
-- Every ban is mirrored to drop_ip.log purely so the Blockade tab can show
-- and lift it — the panel cannot read a shared dict. LOG_DIR, not RULE_DIR:
-- rule/ is root-owned and the workers run as www.
local function ban(ip, secs, site, rule, hits)
    local blocked = ngx.shared.wafpro_block
    if not blocked then return end
    local now = ngx.time()
    -- repeat offenders: every ban within a day multiplies the next one,
    -- capped at a day (a one-off trip stays short, a persistent bot does not)
    if (state.cfg or {}).ban_escalate ~= false then
        local n = blocked:incr('n:' .. ip, 1)
        if not n then blocked:set('n:' .. ip, 1, 86400); n = 1 end
        secs = secs * n
        if secs > 86400 then secs = 86400 end
    end
    blocked:set(ip, now, secs)
    local f = io.open(LOG_DIR .. 'drop_ip.log', 'a')
    if f then
        -- '|' cannot appear unescaped: it is the field separator
        local u = (ngx.var.request_uri or ''):sub(1, 300):gsub('|', '%%7C')
        f:write(fmt('%s|%d|%d|%s|%s|%d|%s\n', ip, now + secs, hits or 0, esc(site), esc(rule), now, esc(u)))
        f:close()
    end
end

-- Auto-ban bookkeeping: too many blocks inside retry_cycle -> banned.
local function auto_ban(ip, site, rule)
    local cfg = state.cfg or {}
    -- Request defence: the site's own numbers when set, else the Global ones
    local sc = state.sites and state.sites[site]
    if sc and sc.tolerate == false then return end
    local retry = (sc and sc.retry > 0) and sc.retry or tonumber(cfg.retry) or 0
    if retry <= 0 then return end                 -- feature off
    local dict = ngx.shared.wafpro_cc
    if not dict then return end

    local cycle = (sc and sc.retry_cycle > 0) and sc.retry_cycle or tonumber(cfg.retry_cycle) or 60
    local key = 'b:' .. ip
    local n = dict:incr(key, 1)
    if not n then
        dict:set(key, 1, cycle)
        n = 1
    end
    if n < retry then return end
    dict:delete(key)
    ban(ip, (sc and sc.retry_time > 0) and sc.retry_time or tonumber(cfg.retry_time) or 600, site, rule, n)
end

-- ip is the resolved client address (honours cdn/X-Forwarded-For), not
-- necessarily remote_addr — logging the proxy's IP would make the Blockade
-- and top-attacker views useless behind a CDN.
local FRIENDLY = {
    get = 'Malicious request parameters', post = 'Malicious request body',
    cookie = 'Malicious cookie', scan = 'Scanner probe', ['user-agent'] = 'Blocked client',
    php2shell = 'Unsafe upload request', ['form-data'] = 'Malformed upload request',
}

-- 444 closes the connection, so a page only makes sense for real statuses.
-- The page is the panel's template with a few {placeholders}; values are
-- escaped since the rule payload is attacker text.
local function html_esc(s)
    return (tostring(s or ''):gsub('[&<>"\']', { ['&'] = '&amp;', ['<'] = '&lt;', ['>'] = '&gt;',
                                                ['"'] = '&quot;', ["'"] = '&#39;' }))
end
-- a whole HTML answer from the access phase
local function page_out(status, html)
    ngx.status = status
    ngx.header['Content-Type'] = 'text/html; charset=utf-8'
    ngx.header['Cache-Control'] = 'no-store'
    ngx.print(html)
    return ngx.exit(status)
end

local function block_page(ip, rule, status)
    local tpl = state.block_html
    if not tpl or tpl == '' or status == 444 or (state.cfg or {}).block_page == false then
        return ngx.exit(status)
    end
    local key = rule:match('^[^:]+') or rule
    local body = tpl:gsub('{(%w+)}', {
        ip = html_esc(ip), status = tostring(status),
        rule = html_esc(FRIENDLY[key] or 'Request blocked by the firewall'),
        time = os.date('%Y-%m-%d %H:%M:%S'),
        id = ngx.var.request_id or fmt('%x', ngx.time()),
    })
    ngx.status = status
    ngx.header['Content-Type'] = 'text/html; charset=utf-8'
    ngx.header['Cache-Control'] = 'no-store'
    ngx.print(body)
    return ngx.exit(status)
end

local function deny(ip, site, rule, payload, status)
    log_block(ip, site, rule, payload, status)
    -- a banned IP's own ban hit must not feed the counter again, and the
    -- panel's self-test must not get the server's own address banned
    if rule ~= 'banned' and rule ~= 'cc-blocked' and not ngx.ctx.wafpro_testing then
        pcall(auto_ban, ip, site, rule)
    end
    -- a rule with its own response page (Region "Response") answers with
    -- it under whatever status the rule has, 200 included
    local page = ngx.ctx.wafpro_page
    if page and status ~= 444 then
        ngx.status = status
        ngx.header['Content-Type'] = 'text/html; charset=utf-8'
        ngx.header['Cache-Control'] = 'no-store'
        ngx.print(page)
        return ngx.exit(status >= 200 and status < 300 and ngx.HTTP_OK or status)
    end
    if status >= 400 and status < 500 and status ~= 444 then
        return block_page(ip, rule, status)
    end
    return ngx.exit(status)
end

-- ---------------- checks ----------------

local function match_any(rules, subject)
    if not subject or #rules == 0 then return nil end
    -- Resolve ngx.re at call time, never at module load: this module is first
    -- require()d from init_by_lua (master, config-parse time) where ngx.re does
    -- not exist. Caching it up top left it nil forever, so every rule silently
    -- never matched and the engine passed all traffic.
    local re_find = ngx.re.find
    for i = 1, #rules do
        -- 'joi': jit-compile + cache the pattern, case-insensitive
        local ok, from = pcall(re_find, subject, rules[i], 'joi')
        -- a bad user-supplied pattern must not take the request down
        if ok and from then return rules[i] end
    end
    return nil
end

-- match_any for the detection lists: the pattern that fired goes into the
-- block record ("Filter rule" in Blockade details).
local function match_rx(rules, subject)
    local hit = match_any(rules, subject)
    if hit then ngx.ctx.wafpro_rx = hit end
    return hit
end

-- Which managed site is this request for? Host header first (it carries
-- the real name for wildcard/alias domains), then the server block's own
-- server_name — that one cannot be spoofed and always maps for a request
-- that landed in a site's vhost.
local function resolve_site(host)
    local ex = state.dom_exact
    local s = ex[host]
    if s then return s end
    for i = 1, #state.dom_wild do
        local w = state.dom_wild[i]
        if #host > #w.suffix and host:sub(-#w.suffix) == w.suffix then return w.site end
    end
    local sn = ngx.var.server_name
    if sn and sn ~= '' and sn ~= '_' then
        sn = sn:lower()
        s = ex[sn]
        if s then return s end
        if state.sites[sn] then return sn end
    end
    if state.sites[host] then return host end
    return nil
end

-- sc is the site's config: CDN is per site, since one box can host a site
-- behind Cloudflare next to one served directly. Trusting XFF on a site that
-- is NOT behind a proxy would let anyone spoof their IP.
--
-- Behind a proxy the trustworthy entry is the one the proxy itself appended:
-- the right-most address that is not private/our own. The left-most one is
-- whatever the client chose to send.
local function client_addr(sc)
    -- A connection from Cloudflare's own network can only be Cloudflare, so
    -- its CF-Connecting-IP is trusted even with the CDN switch off. Without
    -- this a proxied site saw a handful of Cloudflare addresses as "the
    -- visitors": crawlers became fake spiders, CC bans hit everyone behind
    -- the same edge, and region rules looked at Cloudflare's location.
    local cf = ngx.var.http_cf_connecting_ip
    if cf and state.cf then
        local k, kk = parse_ip(ngx.var.remote_addr)
        if k and in_set(state.cf, { kind = k, key = kk }) and parse_ip(cf) then
            return cf
        end
    end
    -- the site's CDN headers, in order; a list header (X-Forwarded-For)
    -- gives its last address that is not LAN / this server, or its first
    -- one with "Get the first IP"
    if sc and sc.cdn and #sc.cdn_headers > 0 then
        for i = 1, #sc.cdn_headers do
            local v = ngx.var['http_' .. sc.cdn_headers[i]:lower():gsub('-', '_')]
            if v and v ~= '' then
                local parts = split(v, ',')
                local a, b, step = #parts, 1, -1
                if sc.cdn_first then a, b, step = 1, #parts, 1 end
                for j = a, b, step do
                    local p = parts[j]:gsub('^%s+', ''):gsub('%s+$', '')
                    local kind, key = parse_ip(p)
                    if kind then
                        local c = { kind = kind, key = key }
                        if not in_set(state.lan, c) and not in_set(state.self_ip, c) then return p end
                    end
                end
            end
        end
        return ngx.var.remote_addr
    end
    if (sc and sc.cdn) or (state.cfg or {}).cdn then
        if cf and parse_ip(cf) then return cf end
        local xff = ngx.var.http_x_forwarded_for
        if xff then
            local parts = split(xff, ',')
            for i = #parts, 1, -1 do
                local p = parts[i]:gsub('^%s+', ''):gsub('%s+$', '')
                local kind, key = parse_ip(p)
                if kind then
                    local c = { kind = kind, key = key }
                    if not in_set(state.lan, c) and not in_set(state.self_ip, c) then
                        return p
                    end
                end
            end
        end
        local xr = ngx.var.http_x_real_ip
        if xr and parse_ip(xr) then return xr end
    end
    return ngx.var.remote_addr
end

-- Site-wide request rate over the last second, used by Smart CC and the
-- waiting room. Keyed per second so the bucket expires on its own.
local function site_rate(site)
    local dict = ngx.shared.wafpro_cc
    if not dict then return 0 end
    local key = 'r:' .. site .. ':' .. ngx.time()
    local n = dict:incr(key, 1)
    if not n then
        dict:set(key, 1, 2)
        return 1
    end
    return n
end

-- Smart CC: a fixed per-IP limit is either too loose in a flood or too tight on
-- a busy day. When the whole site is above smart_at req/s, every visitor's
-- allowance is tightened (down to a quarter at 4x the threshold), and it
-- relaxes on its own once the surge passes.
local function effective_cc_limit(sc, rate)
    if not sc.smart_cc then return sc.cc_limit, false end
    local at = tonumber(state.cfg.smart_at) or 50
    if rate <= at then return sc.cc_limit, false end
    local over = rate / at
    local div = over >= 4 and 4 or (over >= 2 and 2 or 1.5)
    local lim = floor(sc.cc_limit / div)
    if lim < 5 then lim = 5 end
    return lim, true
end

-- fetch/XHR calls a page makes (Sec-Fetch-Dest: empty, JSON, X-Requested-
-- With). A single-page app (Nuxt, Next, React) fires several per click, so
-- one real visitor easily passes a per-minute page budget — those calls get
-- their own, wider bucket instead of sharing the page-load one.
local function is_api_call()
    local dest = ngx.var.http_sec_fetch_dest
    if dest == 'empty' then return true end
    if ngx.var.http_x_requested_with then return true end
    local accept = ngx.var.http_accept or ''
    return accept:find('application/json', 1, true) ~= nil and not accept:find('text/html', 1, true)
end

-- What one "client" is for CC (Request Type): the IP (Super strict), the
-- IP on one exact URL with its query string (Loose) or without it (Standard),
-- or IP + user-agent (Strict: many people behind one NAT/office address).
local function cc_key(sc, site, ip, api)
    local who = ip
    local k = sc.cc_key
    if k == 'url' then who = ip .. '|' .. (ngx.var.request_uri or '')
    elseif k == 'path' then who = ip .. '|' .. (ngx.var.uri or '')
    elseif k == 'ipua' then who = ip .. '|' .. (ngx.var.http_user_agent or '') end
    return who .. '|' .. site .. (api and '|a' or '')
end

local function cc_check(site, sc, ip, rate)
    local dict = ngx.shared.wafpro_cc
    if not dict then return end
    local api = is_api_call()
    local key = cc_key(sc, site, ip, api)
    local n = dict:incr(key, 1)
    if not n then
        dict:set(key, 1, sc.cc_cycle)
        return
    end
    local limit, smart = effective_cc_limit(sc, rate)
    if api then limit = limit * (tonumber(state.cfg.cc_api_mult) or 5) end
    if n > limit then
        dict:delete(key)
        ban(ip, sc.cc_block, site, smart and 'smart-cc' or 'cc', n)
        return deny(ip, site, smart and 'smart-cc' or 'cc',
                    fmt('%d req / %ds (limit %d%s)', n, sc.cc_cycle, limit,
                        smart and fmt(', site at %d/s', rate) or ''),
                    tonumber(state.cfg.cc_status) or 444)
    end
end

-- Custom rules: user-defined multi-condition matching. Each rule is a set of
-- AND-conditions; if they all match, the action fires (allow = skip the rest,
-- block/code = deny). A bad regex or missing field can never take a request
-- down — the whole thing runs under pcall from waf.lua.

-- Pull the subject string for a text field from the request.
local function cust_subject(c, ctx)
    local fld = c.field
    if fld == 'method' then return ctx.method
    elseif fld == 'uri' then return ctx.uri
    elseif fld == 'uri_args' then return ctx.request_uri
    elseif fld == 'user_agent' then return ctx.ua
    elseif fld == 'referer' then return ngx.var.http_referer
    elseif fld == 'cookie' then return ngx.var.http_cookie
    elseif fld == 'args' then return ctx.args
    elseif fld == 'uri_param' then
        local a = ngx.req.get_uri_args(tonumber((state.cfg or {}).max_params) or 8000)
        local v = a[c.extra]
        if type(v) == 'table' then v = v[1] end
        return v
    elseif fld == 'header' then
        return ngx.var['http_' .. (c.extra or ''):gsub('-', '_'):lower()]
    end
    return nil
end

-- Apply one operator. subj may be nil (field absent) — only the negative
-- operators can be true then.
local function cust_op(op, subj, val)
    if op == 'exists' then return subj ~= nil end
    if op == 'nexists' then return subj == nil end
    if subj == nil then
        -- "not equal / not contains" against a missing field is vacuously true
        return op == 'ne' or op == 'ncontains'
    end
    subj = tostring(subj)
    if op == 'eq' then return subj == val
    elseif op == 'ne' then return subj ~= val
    elseif op == 'contains' then return subj:find(val, 1, true) ~= nil
    elseif op == 'ncontains' then return subj:find(val, 1, true) == nil
    elseif op == 'prefix' then return subj:sub(1, #val) == val
    elseif op == 'suffix' then return #val <= #subj and subj:sub(-#val) == val
    elseif op == 'regex' then
        -- resolve ngx.re at call time, same reason as match_any
        local ok, m = pcall(ngx.re.find, subj, val, 'joi')
        return ok and m ~= nil
    elseif op == 'in' then
        for _, x in ipairs(split(val, ',')) do
            if subj == x:gsub('^%s+', ''):gsub('%s+$', '') then return true end
        end
        return false
    end
    return false
end

local function cust_cond(c, ctx)
    -- ip / country match against a compiled bin of ranges
    if c.field == 'ip' or c.field == 'country' then
        if c.field == 'country' and ctx.client.kind == 6 and #(c.set.v6 or '') < 32 then
            return false
        end
        local hit = in_set(c.set, ctx.client)
        if c.op == 'notmatch' then return not hit end
        return hit
    end
    return cust_op(c.op, cust_subject(c, ctx), c.value)
end

local function custom_check(site, ctx)
    local list = state.custom_by_site[site]
    local wild = state.custom_by_site['*']
    if not list and not wild then return end

    -- a rule matches when every condition of at least one group matches
    local function matches(r)
        local cur, ok = nil, false
        for j = 1, #r.conds do
            local c = r.conds[j]
            if c.group ~= cur then
                if ok then return true end
                cur, ok = c.group, true
            end
            if ok and not cust_cond(c, ctx) then ok = false end
        end
        return ok
    end
    local function apply(rs)
        for i = 1, #rs do
            local r = rs[i]
            if #r.conds > 0 and matches(r) then
                if r.action == 'allow' then
                    log_hit(ctx.ips, site, r.id, 'release')
                    ctx.allow = true
                    return true                     -- whitelist: stop, let it through
                end
                if r.action == 'verify' then
                    log_hit(ctx.ips, site, r.id, 'intercept')
                    return 'verify'                 -- the caller runs the browser check
                end
                local st = (r.action == 'code') and r.status or (tonumber(state.cfg.custom_status) or 403)
                log_hit(ctx.ips, site, r.id, 'intercept')
                return deny(ctx.ips, site, 'custom:' .. r.id, 'custom rule', st)
            end
        end
    end
    local res = list and apply(list)
    if res then return res end
    return wild and apply(wild) or nil
end

-- Traffic limit: rate-limit a specific URL per IP (or per IP+UA). Lowest
-- priority by design (checked last) and meant for API endpoints, not whole
-- sites — a per-second cap that either returns a status code or blocks the IP.
local function traffic_check(site, ips, uri, ua)
    local list = state.traffic_by_site[site]
    local wild = state.traffic_by_site['*']
    if not list and not wild then return end
    local dict = ngx.shared.wafpro_cc
    if not dict then return end
    local now = ngx.time()

    local function count(key, ttl)
        local n = dict:incr(key, 1)
        if not n then dict:set(key, 1, ttl); n = 1 end
        return n
    end
    local function apply(rs)
        for i = 1, #rs do
            local r = rs[i]
            if match_any({ r.url }, uri) then
                -- who shares a budget: one IP, one IP+UA, or everybody
                local who = r.dim == 'all' and '*' or ips
                if r.dim == 'ipua' then who = who .. ':' .. (ua and #ua > 0 and ua or '-') end
                local base = 't:' .. r.id .. ':' .. who
                local why
                if r.rate > 0 then
                    local n = count(base .. ':' .. now, 2)
                    if n > r.rate then why = fmt('%s %d/s > %d', r.url, n, r.rate) end
                end
                if not why and r.win > 0 and r.winmax > 0 then
                    -- fixed window of r.win seconds
                    local n = count(base .. ':w' .. math.floor(now / r.win), r.win + 1)
                    if n > r.winmax then why = fmt('%s %d in %ds > %d', r.url, n, r.win, r.winmax) end
                end
                if why then
                    if r.action == 'block' then
                        -- an 'all IPs' rule bans the client that tipped it over
                        ban(ips, 600, site, 'traffic-block', 0)
                        return deny(ips, site, 'traffic-block', why, tonumber(state.cfg.black_status) or 444)
                    end
                    if r.action == 'content' then
                        if r.ret == '444' then return deny(ips, site, 'traffic', why, 444) end
                        log_block(ips, site, 'traffic', why, 429)
                        ngx.status = 429
                        ngx.header['Cache-Control'] = 'no-store'
                        if r.ret == 'json' then
                            ngx.header['Content-Type'] = 'application/json; charset=utf-8'
                            ngx.print(state.limit_json or '{"code":429,"msg":"Too many requests"}')
                        else
                            ngx.header['Content-Type'] = 'text/html; charset=utf-8'
                            ngx.print(state.limit_html or 'Too many requests')
                        end
                        return ngx.exit(429)
                    end
                    return deny(ips, site, 'traffic', why, r.status)
                end
            end
        end
    end
    if list then apply(list) end
    if wild then apply(wild) end
end

-- Crawl protection: bots that are not verified crawlers get their own, much
-- tighter budget. They are not blocked outright — plenty are harmless — they
-- just do not get to hammer the site.
local function crawl_check(site, sc, ip, ua)
    if not ua or not state.crawl_ua then return end
    if not match_any({ state.crawl_ua }, ua) then return end
    local dict = ngx.shared.wafpro_cc
    if not dict then return end
    local key = 'w:' .. ip .. '|' .. site
    local n = dict:incr(key, 1)
    if not n then
        dict:set(key, 1, 60)
        return
    end
    if n > sc.crawl_limit then
        return deny(ip, site, 'crawl', fmt('%d req/min (limit %d)', n, sc.crawl_limit),
                    tonumber(state.cfg.crawl_status) or 429)
    end
end

-- Waiting room: once the site takes more than wait_limit requests a second
-- (0 = always), at most wait_users visitors are active at a time. A visitor
-- let in keeps a cookie that stays valid while it is active (wait_time
-- minutes since its last request); everyone else gets the waiting page,
-- which retries by itself. Active visitors are counted per wait_time window
-- (this window + the last), which needs no cleanup when they leave.
local function wait_page(sc)
    if sc.wait_text ~= '' then
        return '<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="5">' ..
            '<meta name="viewport" content="width=device-width,initial-scale=1"><title>Please wait</title>' ..
            '<style>body{margin:0;font:15px/1.7 -apple-system,"PingFang SC","Microsoft YaHei","Segoe UI",sans-serif;' ..
            'color:#3a424d;background:#f2f5f9;display:flex;align-items:center;justify-content:center;min-height:100vh}' ..
            'div{background:#fff;border-radius:10px;padding:32px 40px;max-width:420px;text-align:center}</style></head>' ..
            '<body><div>' .. html_esc(sc.wait_text) .. '</div></body></html>'
    end
    return state.wait_html or '<h1>Please wait</h1><p>The site is busy. Retrying shortly.</p>'
end

local function wait_check(site, sc, ip, rate)
    if sc.wait_limit > 0 and rate <= sc.wait_limit then return end
    local dict = ngx.shared.wafpro_cc
    if not dict then return end
    local ttl = math.max(sc.wait_time, 1) * 60
    local tok = ngx.var.cookie_wafpro_wr
    if tok and dict:get('wr:' .. site .. ':' .. tok) then
        dict:set('wr:' .. site .. ':' .. tok, 1, ttl)        -- still active
        return
    end
    local slot = floor(ngx.time() / ttl)
    local cur = dict:get('wrn:' .. site .. ':' .. slot) or 0
    local prev = dict:get('wrn:' .. site .. ':' .. (slot - 1)) or 0
    if cur + prev < sc.wait_users then
        local n = dict:incr('wrn:' .. site .. ':' .. slot, 1)
        if not n then dict:set('wrn:' .. site .. ':' .. slot, 1, ttl * 2) end
        tok = ngx.md5(ip .. ngx.now() .. math.random())
        dict:set('wr:' .. site .. ':' .. tok, 1, ttl)
        ngx.header['Set-Cookie'] = 'wafpro_wr=' .. tok .. '; Path=/; SameSite=Lax'
        return
    end
    log_block(ip, site, 'waiting-room', fmt('%d active visitors (limit %d), site at %d/s',
              cur + prev, sc.wait_users, rate), 503)
    ngx.header['Retry-After'] = '5'
    return page_out(503, wait_page(sc))
end

-- The request body, whether nginx kept it in memory or spilled it to a temp
-- file (anything past client_body_buffer_size). A spilled body used to skip
-- inspection entirely; now its first body_scan_kb are read.
local function raw_body()
    ngx.req.read_body()
    local b = ngx.req.get_body_data()
    if b then return b end
    local fp = ngx.req.get_body_file()
    if not fp then return nil end
    local f = io.open(fp, 'rb')
    if not f then return nil end
    b = f:read((tonumber((state.cfg or {}).body_scan_kb) or 1024) * 1024)
    f:close()
    return b
end

-- A JSON request body, with \uXXXX escapes for ASCII decoded.
local function json_body(ctx)
    if ctx.json_read then return ctx.json end
    ctx.json_read = true
    local ct = ngx.var.content_type or ''
    if not ct:lower():find('json', 1, true) then return nil end
    local b = raw_body()
    if not b then return nil end
    b = b:gsub('\\u00(%x%x)', function(h) return char(tonumber(h, 16)) end)
         :gsub('\\/', '/')
    ctx.json = b
    return b
end

-- Read an urlencoded POST body once per request, however many checks want it.
-- Fields that carry free text in every CMS (posts, comments, messages,
-- search boxes). Article bodies legitimately contain SQL, script and shell
-- snippets, so the keyword rules skip their values; semantic analysis
-- (libinjection) still sees them. Very long names are machine-made and get
-- the same treatment.
local FREE_TEXT = {}
for w in ([[content contents body msg message subject text comment comments description
    excerpt post_content newcontent kw keyword srchtxt file files img html editor]]):gmatch('%S+') do
    FREE_TEXT[w] = true
end

-- each_value() callback: match one decoded name or value against rules.
-- skip_free: leave out the values of FREE_TEXT fields (form bodies only)
local function regex_judge(rules, skip_free)
    return function(k, v)
        if skip_free and v ~= k then
            local name = tostring(k):lower()
            if FREE_TEXT[name] or #name > 64 then return nil end
        end
        if match_rx(rules, v) then return tostring(k), v:sub(1, 200) end
    end
end

-- How many query / form parameters are decoded and judged. Requests with
-- more are refused outright (max_params), so nothing past this limit can
-- ride along unexamined.
local function arg_limit()
    return tonumber((state.cfg or {}).max_params) or 8000
end

-- Stream the request body (memory or temp file) to fn in chunks; fn returns
-- true to stop. At most mp_scan_mb of a spilled body is read.
local function each_body_chunk(fn)
    local data = ngx.req.get_body_data()
    if data then return fn(data) end
    local fp = ngx.req.get_body_file()
    if not fp then return end
    local f = io.open(fp, 'rb')
    if not f then return end
    local limit = (tonumber(state.cfg.mp_scan_mb) or 64) * 1048576
    local seen = 0
    while seen < limit do
        local chunk = f:read(262144)
        if not chunk then break end
        seen = seen + #chunk
        local stop = fn(chunk)
        if stop then f:close(); return stop end
    end
    f:close()
end

-- boundary= parameter of a multipart Content-Type. The parameter name is
-- case-insensitive, its value is not.
local function mp_boundary(ct)
    local _, e = ct:lower():find('boundary=', 1, true)
    if not e then return nil end
    local rest = ct:sub(e + 1)
    return rest:match('^"([^"]+)"') or rest:match('^([^;%s]+)')
end

-- The text fields of a multipart/form-data body — what PHP puts in $_POST.
-- File parts (filename=) are skipped without buffering. Returns
-- (args table shaped like ngx.decode_args, field count, error or nil).
local MP_VALUE_MAX = 65536
local function multipart_fields(ct)
    local boundary = mp_boundary(ct)
    if not boundary or #boundary > 200 then return nil, 0, 'multipart without a usable boundary' end
    local marker = '\n--' .. boundary
    local limit = arg_limit()
    ngx.req.read_body()

    -- each_body_chunk stops at mp_scan_mb; a field placed after that much
    -- file data would go unread, so such a body is refused instead. The
    -- size comes from Content-Length, or from the temp file for a chunked
    -- request (a body still in memory is far below the limit).
    local mb = tonumber(state.cfg.mp_scan_mb) or 64
    local size = tonumber(ngx.var.content_length or '')
    if not size and not ngx.req.get_body_data() then
        local fp = ngx.req.get_body_file()
        local f = fp and io.open(fp, 'rb')
        if f then size = f:seek('end'); f:close() end
    end
    if size and size > mb * 1048576 then
        return nil, 0, fmt('multipart body %d bytes > mp_scan_mb %d MB', size, mb), 413
    end

    local args, count, err = {}, 0, nil
    -- the body opens with the delimiter: a leading '\n' lets the marker
    -- search find it like every later one
    local st = { mode = 'pre', carry = '\n', part = {}, hdrs = 0 }

    local function add(piece)
        local p = st.part
        if p.len < MP_VALUE_MAX and piece ~= '' then
            piece = piece:sub(1, MP_VALUE_MAX - p.len)
            p.buf[#p.buf + 1] = piece
            p.len = p.len + #piece
        end
    end
    local function finish()
        local p = st.part
        local v = concat(p.buf)
        local old = args[p.name]
        if old == nil then args[p.name] = v
        elseif type(old) == 'table' then old[#old + 1] = v
        else args[p.name] = { old, v } end
    end

    each_body_chunk(function(chunk)
        local buf = st.carry .. chunk
        local pos = 1
        while true do
            local mode = st.mode
            if mode == 'end' then break
            elseif mode == 'hdr' then
                local nl = buf:find('\n', pos, true)
                if not nl then break end
                local l = buf:sub(pos, nl - 1)
                if l:sub(-1) == '\r' then l = l:sub(1, -2) end
                pos = nl + 1
                if l == '' then
                    local p = st.part
                    if p.name and not p.file then
                        count = count + 1
                        if count > limit then err = fmt('%d+ multipart fields', count); return true end
                        p.buf, p.len = {}, 0
                        st.mode = 'text'
                    else
                        st.mode = 'file'
                    end
                else
                    st.hdrs = st.hdrs + 1
                    if st.hdrs > 64 then err = 'too many headers in one multipart part'; return true end
                    local low = l:lower()
                    if low:sub(1, 20) == 'content-disposition:' then
                        if low:find('filename%*?=') then st.part.file = true end
                        local _, e = low:find('[;%s]name="')
                        if e then
                            st.part.name = l:sub(e + 1):match('^([^"]*)')
                        else
                            _, e = low:find('[;%s]name=')
                            if e then st.part.name = l:sub(e + 1):match('^([^;%s]*)') end
                        end
                    end
                end
            elseif mode == 'delim' then
                -- buf at pos is "\n--boundary": "--" after it closes the body,
                -- anything else runs to the end of the line
                local after = pos + #marker
                if #buf < after + 1 then break end
                if buf:sub(after, after + 1) == '--' then st.mode = 'end'; return true end
                local nl = buf:find('\n', after, true)
                if not nl then break end
                pos = nl + 1
                st.mode, st.part, st.hdrs = 'hdr', {}, 0
            else                                            -- pre / text / file
                local idx = buf:find(marker, pos, true)
                if idx then
                    if mode == 'text' then
                        local c = buf:sub(pos, idx - 1)
                        if c:sub(-1) == '\r' then c = c:sub(1, -2) end
                        add(c); finish()
                    end
                    pos, st.mode = idx, 'delim'
                else
                    -- keep enough of the tail for a marker split across
                    -- chunks (plus the '\r' in front of it)
                    local safe = #buf - #marker - 1
                    if safe >= pos then
                        if mode == 'text' then add(buf:sub(pos, safe)) end
                        pos = safe + 1
                    end
                    break
                end
            end
        end
        st.carry = buf:sub(pos)
        -- no header or delimiter line is this long
        if #st.carry > 65536 then err = 'oversized multipart header line'; return true end
    end)
    -- a body cut short (or past mp_scan_mb) still has its last field judged
    if not err and st.mode == 'text' then finish() end
    return args, count, err
end

local function form_body(ctx)
    if ctx.body_read then return ctx.body end
    ctx.body_read = true
    if ctx.method ~= 'POST' and ctx.method ~= 'PUT' and ctx.method ~= 'PATCH' then return nil end
    local ct = (ngx.var.content_type or ''):lower()
    if ct:find('application/x-www-form-urlencoded', 1, true) then
        local b = raw_body()
        ctx.body_raw = b
        -- count fields on the raw body: a decoded value may contain '&'
        if b then local _, n = b:gsub('&', ''); ctx.body_fields = n + 1 end
        ctx.body = b and ngx.unescape_uri(b) or nil
    elseif ct:find('multipart/form-data', 1, true) then
        -- PHP puts multipart text fields in $_POST exactly like urlencoded
        -- ones, so they get every check a form body gets
        local args, n, err, status = multipart_fields(ngx.var.content_type)
        ctx.body_fields, ctx.body_err, ctx.body_err_status = n, err, status
        if args then
            ctx.body_args = args
            local parts = {}
            for k, v in pairs(args) do
                if type(v) == 'table' then
                    for _, x in ipairs(v) do parts[#parts + 1] = k .. '=' .. x end
                else
                    parts[#parts + 1] = k .. '=' .. v
                end
            end
            ctx.body = concat(parts, '&')
        end
    end
    return ctx.body
end

-- The form body decoded into name -> value(s), urlencoded or multipart.
local function body_args(ctx)
    local _ = form_body(ctx)
    if ctx.body_args then return ctx.body_args end
    if not ctx.body_raw then return nil end
    ctx.body_args = ngx.decode_args(ctx.body_raw, arg_limit())
    return ctx.body_args
end

-- ---------------- browser verification ----------------
--
-- A scripted client (curl, python-requests, most scrapers) does not run
-- JavaScript. The challenge page computes the verification cookie in JS and
-- reloads; a browser never notices beyond one quick reload. The cookie is an
-- HMAC over ip + user-agent + day, so it cannot be replayed from elsewhere.

local function verify_token(ips, ua)
    local raw = ngx.hmac_sha1(state.secret, ips .. '|' .. (ua or '') .. '|' .. os.date('%Y%m%d'))
    return (ngx.encode_base64(raw):gsub('[^%w]', ''):sub(1, 22))
end

local function verified(ips, ua)
    local c = ngx.var.cookie_wafpro_v
    return c ~= nil and c == verify_token(ips, ua)
end

-- Only top-level page loads get the challenge. XHR/fetch/API calls and
-- assets would just break — they are judged by the cookie a page load set.
local function wants_html()
    local m = ngx.var.request_method
    if m ~= 'GET' and m ~= 'HEAD' then return false end
    if ngx.var.http_x_requested_with then return false end
    local accept = ngx.var.http_accept or ''
    return accept:find('text/html', 1, true) ~= nil
end

-- Verification methods (Set CC Rules > Verification Method):
--   browser  the page proves it runs JavaScript (a short hash puzzle) and reloads
--   js       "Redirect": the page sets the cookie and redirects straight back
--   code     a number shown on the page is typed back
--   renji    "Captcha": digits drawn as a noisy SVG dot matrix, typed back
--   huadong  "Slide": a slider dragged to the end
-- The last three post to /.wafpro-verify; the answer waits in the shared
-- dict under a one-time nonce for five minutes. Passing sets the same
-- day-long cookie as the browser check.
local VERIFY_PATH = '/.wafpro-verify'

-- 5x7 dot-matrix digits for the captcha
local DIGITS = {
    ['0'] = { '01110', '10001', '10011', '10101', '11001', '10001', '01110' },
    ['1'] = { '00100', '01100', '00100', '00100', '00100', '00100', '01110' },
    ['2'] = { '01110', '10001', '00001', '00010', '00100', '01000', '11111' },
    ['3'] = { '11110', '00001', '00001', '01110', '00001', '00001', '11110' },
    ['4'] = { '00010', '00110', '01010', '10010', '11111', '00010', '00010' },
    ['5'] = { '11111', '10000', '11110', '00001', '00001', '10001', '01110' },
    ['6'] = { '00110', '01000', '10000', '11110', '10001', '10001', '01110' },
    ['7'] = { '11111', '00001', '00010', '00100', '01000', '01000', '01000' },
    ['8'] = { '01110', '10001', '10001', '01110', '10001', '10001', '01110' },
    ['9'] = { '01110', '10001', '10001', '01111', '00001', '00010', '01100' },
}
local function captcha_svg(code)
    local out = { '<svg xmlns="http://www.w3.org/2000/svg" width="168" height="56" viewBox="0 0 168 56">',
                  '<rect width="168" height="56" rx="6" fill="#f2f5f9"/>' }
    for _ = 1, 6 do
        out[#out + 1] = fmt('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#%02x%02x%02x" stroke-width="1"/>',
            math.random(0, 168), math.random(0, 56), math.random(0, 168), math.random(0, 56),
            math.random(120, 200), math.random(120, 200), math.random(120, 200))
    end
    for i = 1, #code do
        local g = DIGITS[code:sub(i, i)]
        local ox, oy = 14 + (i - 1) * 38 + math.random(-3, 3), 10 + math.random(-4, 4)
        local col = fmt('#%02x%02x%02x', math.random(20, 90), math.random(60, 120), math.random(20, 90))
        for r = 1, 7 do
            for c = 1, 5 do
                if g[r]:sub(c, c) == '1' then
                    out[#out + 1] = fmt('<rect x="%d" y="%d" width="4" height="4" fill="%s"/>',
                        ox + (c - 1) * 5 + math.random(0, 1), oy + (r - 1) * 5 + math.random(0, 1), col)
                end
            end
        end
    end
    for _ = 1, 40 do
        out[#out + 1] = fmt('<circle cx="%d" cy="%d" r="1" fill="#9aa"/>', math.random(0, 168), math.random(0, 56))
    end
    out[#out + 1] = '</svg>'
    return concat(out)
end

local VERIFY_CSS = 'body{margin:0;font:14px/1.6 -apple-system,"PingFang SC","Microsoft YaHei","Segoe UI",sans-serif;' ..
    'color:#3a424d;background:#f2f5f9;display:flex;align-items:center;justify-content:center;min-height:100vh}' ..
    '.b{background:#fff;border-radius:10px;box-shadow:0 9px 28px rgba(0,0,0,.06);padding:32px 36px;width:340px;text-align:center}' ..
    'h1{font-size:18px;margin:0 0 8px;color:#131313;font-weight:500}p{margin:0 0 18px;color:#999;font-size:13px}' ..
    'input{width:100%;box-sizing:border-box;height:38px;border:1px solid #dcdfe6;border-radius:6px;padding:0 10px;' ..
    'font-size:16px;letter-spacing:4px;text-align:center;outline:0}input:focus{border-color:#20a53a}' ..
    'button{margin-top:14px;width:100%;height:38px;border:0;border-radius:6px;background:#20a53a;color:#fff;font-size:14px;cursor:pointer}' ..
    '.code{font:600 30px/1 ui-monospace,Menlo,monospace;letter-spacing:10px;color:#20a53a;margin:6px 0 18px;user-select:none}' ..
    '.s{position:relative;height:40px;border-radius:20px;background:#f2f5f9;border:1px solid #dcdfe6;overflow:hidden;user-select:none}' ..
    '.s i{position:absolute;left:0;top:0;bottom:0;width:0;background:#e9f6ec}' ..
    '.s b{position:absolute;left:0;top:0;width:40px;height:38px;border-radius:19px;background:#20a53a;cursor:grab;touch-action:none}' ..
    '.s span{position:relative;line-height:38px;color:#999;font-size:13px;pointer-events:none}'

local function verify_form(title, hint, body, nonce, back, extra)
    return fmt('<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' ..
        '<title>%s</title><style>%s</style></head><body><form class="b" method="post" action="%s" id="f">' ..
        '<h1>%s</h1><p>%s</p>%s<input type="hidden" name="n" value="%s"><input type="hidden" name="r" value="%s">' ..
        '%s</form></body></html>', title, VERIFY_CSS, VERIFY_PATH, title, hint, body, nonce, html_esc(back), extra or '')
end

local function challenge(ips, site, ua, reason, method)
    log_block(ips, site, 'challenge', reason, 200)
    method = method or 'browser'
    local back = ngx.var.request_uri or '/'
    if method == 'code' or method == 'renji' or method == 'huadong' then
        local dict = ngx.shared.wafpro_cc
        if dict then
            local nonce = ngx.md5(ips .. ngx.now() .. math.random())
            local answer = method == 'huadong' and 'slide' or fmt('%04d', math.random(0, 9999))
            dict:set('vc:' .. nonce, answer .. '|' .. ips, 300)
            if method == 'code' then
                return page_out(200, verify_form('Security check', 'Enter the code below to continue',
                    '<div class="code">' .. answer .. '</div><input name="a" autocomplete="off" autofocus maxlength="4">',
                    nonce, back, '<button>Continue</button>'))
            elseif method == 'renji' then
                return page_out(200, verify_form('Security check', 'Enter the digits in the picture',
                    '<div style="margin-bottom:16px">' .. captcha_svg(answer) .. '</div>' ..
                    '<input name="a" autocomplete="off" autofocus maxlength="4" inputmode="numeric">',
                    nonce, back, '<button>Continue</button>'))
            end
            return page_out(200, verify_form('Security check', 'Drag the slider to the end to continue',
                '<div class="s" id="s"><i id="t"></i><span>Slide to verify</span><b id="h"></b></div>' ..
                '<input type="hidden" name="a" id="a"><input type="hidden" name="d" id="d">',
                nonce, back,
                '<script>(function(){var s=document.getElementById("s"),h=document.getElementById("h"),' ..
                't=document.getElementById("t"),x0=null,t0=0,max=0,done=false;function pos(e){return(e.touches?e.touches[0]:e).clientX}' ..
                'function down(e){if(done)return;x0=pos(e);t0=Date.now();max=s.clientWidth-h.offsetWidth;e.preventDefault()}' ..
                'function move(e){if(x0===null||done)return;var dx=Math.max(0,Math.min(max,pos(e)-x0));h.style.left=dx+"px";t.style.width=(dx+20)+"px";' ..
                'if(dx>=max-1){done=true;document.getElementById("a").value="slide";document.getElementById("d").value=Date.now()-t0;' ..
                'document.getElementById("f").submit()}}function up(){if(!done&&x0!==null){h.style.left="0";t.style.width="0"}x0=null}' ..
                'h.addEventListener("mousedown",down);h.addEventListener("touchstart",down);document.addEventListener("mousemove",move);' ..
                'document.addEventListener("touchmove",move);document.addEventListener("mouseup",up);document.addEventListener("touchend",up)})()</script>'))
        end
        method = 'browser'
    end
    -- the token travels reversed + base64'd; the page undoes that in JS
    local tok = ngx.encode_base64(verify_token(ips, ua):reverse())
    local tpl = state.challenge_html or
        '<!doctype html><meta charset="utf-8"><title>Checking your browser</title>' ..
        '<p>Checking your browser&hellip;</p><script>{script}</script>'
    local script
    if method == 'js' then
        -- Redirect: set the cookie and go straight back to the page
        script = fmt("(function(){var t=atob('%s').split('').reverse().join('');" ..
            "document.cookie='wafpro_v='+t+'; path=/; max-age=86400; SameSite=Lax';" ..
            "location.replace(location.href)})();", tok)
    else
        -- Browser: a small hash puzzle first, so the page must really execute
        local salt = fmt('%x', math.random(0, 0x7fffffff))
        script = fmt("(function(){var t=atob('%s').split('').reverse().join(''),s='%s',n=0,h;" ..
            "function f(x){var a=2166136261;for(var i=0;i<x.length;i++){a^=x.charCodeAt(i);a=(a*16777619)>>>0}return a}" ..
            "do{h=f(s+n);n++}while(h%%4096!==0&&n<2000000);" ..
            "document.cookie='wafpro_v='+t+'; path=/; max-age=86400; SameSite=Lax';" ..
            "setTimeout(function(){location.reload()},300)})();", tok, salt)
    end
    return page_out(200, (tpl:gsub('{script}', function() return script end)))
end

-- POST /.wafpro-verify from the code / captcha / slide pages
local function verify_answer(ips, ua)
    ngx.req.read_body()
    local args = ngx.req.get_post_args(10) or {}
    local nonce, answer = tostring(args.n or ''), tostring(args.a or ''):gsub('%s', '')
    local back = tostring(args.r or '/')
    if back:sub(1, 1) ~= '/' or back:sub(1, 2) == '//' then back = '/' end
    local dict = ngx.shared.wafpro_cc
    local want = dict and nonce ~= '' and dict:get('vc:' .. nonce)
    if want then
        dict:delete('vc:' .. nonce)
        local a, ip = want:match('^([^|]*)|(.*)$')
        -- a slider dragged faster than a person can is a script
        local fast = a == 'slide' and (tonumber(args.d) or 0) < 250
        if ip == ips and a == answer and not fast then
            ngx.header['Set-Cookie'] = 'wafpro_v=' .. verify_token(ips, ua) .. '; Path=/; Max-Age=86400; SameSite=Lax'
        end
    end
    return ngx.redirect(back, 302)
end

-- ---------------- multipart / PHP2Shell guard ----------------
--
-- CVE-2026-109618 / CVE-2026-109619 ("PHP2Shell") are reached through PHP's
-- own multipart parser before any application code runs. PHP's advisories
-- list what a frontend can bound: bodies without a declared length, the
-- number of parts and of headers per part, field-name nesting, empty file
-- controls, and the session upload-progress field. This does NOT fix PHP —
-- updating PHP is the only complete remedy — it removes the known triggers.
--
-- The body is streamed line by line (memory or temp file), so a large
-- upload never sits in lua memory in one piece.

-- returns (rule, reason) for the first violation, or nil
local function inspect_multipart(sc, ct)
    local cfg = state.cfg
    local boundary = mp_boundary(ct)
    if not boundary or #boundary > 200 then
        return 'form-data', 'multipart without a usable boundary'
    end
    local cl = ngx.var.content_length
    if sc.php_guard and (not cl or cl == '') then
        return 'php2shell', 'multipart body without Content-Length'
    end

    local max_parts = tonumber(cfg.mp_max_parts) or 500
    local max_hdrs = tonumber(cfg.mp_max_headers) or 16
    local max_depth = tonumber(cfg.mp_max_depth) or 10
    local max_empty = tonumber(cfg.mp_max_empty) or 50
    local progress = (cfg.mp_progress_name or 'PHP_SESSION_UPLOAD_PROGRESS'):lower()
    local delim, close = '--' .. boundary, '--' .. boundary .. '--'

    ngx.req.read_body()
    local st = { mode = 'pre', parts = 0, hdrs = 0, empty = 0, carry = '', first = true }
    local verdict, why

    local function line(l)
        if l:sub(-1) == '\r' then l = l:sub(1, -2) end
        if st.first then
            st.first = false
            -- RFC 7578: the body opens with the delimiter (an empty preamble
            -- is what every real client sends)
            if l ~= delim and l ~= '' then
                verdict, why = 'form-data', 'body does not start with the boundary'
                return true
            end
        end
        if l == delim or l == close then
            st.mode = 'hdr'; st.hdrs = 0; st.disp = false
            st.parts = st.parts + 1
            if sc.php_guard and st.parts > max_parts then
                verdict, why = 'php2shell', fmt('%d+ multipart parts', st.parts)
                return true
            end
            return
        end
        if st.mode ~= 'hdr' then return end
        if l == '' then
            if not st.disp then
                verdict, why = 'form-data', 'part without Content-Disposition'
                return true
            end
            st.mode = 'body'
            return
        end
        st.hdrs = st.hdrs + 1
        if sc.php_guard and st.hdrs > max_hdrs then
            verdict, why = 'php2shell', fmt('%d+ headers in one part', st.hdrs)
            return true
        end
        local low = l:lower()
        if low:sub(1, 20) == 'content-disposition:' then
            st.disp = true
            -- two filename= in one part: parsers disagree on which wins, the
            -- classic way to sneak shell.php past an extension check
            local _, nfn = low:gsub('filename%*?=', '')
            if nfn > 1 then
                verdict, why = 'form-data', 'several filename= in one part'
                return true
            end
            if sc.php_guard then
                local name = low:match('[;%s]name="([^"]*)"') or low:match('[;%s]name=([^;%s]+)') or ''
                if name:find(progress, 1, true) then
                    verdict, why = 'php2shell', 'session upload progress field'
                    return true
                end
                local _, depth = name:gsub('%[', '')
                if depth > max_depth then
                    verdict, why = 'php2shell', fmt('field nesting depth %d', depth)
                    return true
                end
                if low:find('filename=""', 1, true) then
                    st.empty = st.empty + 1
                    if st.empty > max_empty then
                        verdict, why = 'php2shell', fmt('%d+ empty file fields', st.empty)
                        return true
                    end
                end
            end
        end
    end

    each_body_chunk(function(chunk)
        local buf = st.carry .. chunk
        local pos = 1
        while true do
            local nl = buf:find('\n', pos, true)
            if not nl then break end
            if line(buf:sub(pos, nl - 1)) then return true end
            pos = nl + 1
        end
        st.carry = buf:sub(pos)
        -- binary file content can run for megabytes without a newline;
        -- no header line is that long, so drop it instead of buffering it
        if #st.carry > 8192 then st.carry = '' end
    end)
    if verdict then return verdict, why end
    if st.parts == 0 then return 'form-data', 'multipart body with no parts' end
    return nil
end

-- ---------------- per-site rule lists ----------------

local function referer_host()
    local r = ngx.var.http_referer
    if not r or r == '' then return nil end
    return (r:match('^%a[%w+.-]*://([^/:?#]+)') or ''):lower()
end

local function host_in(h, list)
    for i = 1, #list do
        local d = list[i]
        if h == d or (d:sub(1, 2) == '*.' and #h > #d - 1 and h:sub(-(#d - 1)) == d:sub(2)) then
            return true
        end
        -- a listed domain also covers its subdomains
        if d:sub(1, 2) ~= '*.' and #h > #d and h:sub(-(#d + 1)) == '.' .. d then return true end
    end
    return false
end

-- URL CC defense: a per-URL budget, checked before the URL whitelist gets a
-- say (the stock WAF's priority) — a login or SMS endpoint can be whitelisted
-- from the filters and still not be hammered
-- the first GET / POST argument whose value matches a regex, as name=value
local function args_hit(t, pattern)
    if not t then return nil end
    local re_find = ngx.re.find
    for k, v in pairs(t) do
        if type(v) ~= 'table' then v = { v } end
        for i = 1, #v do
            local val = type(v[i]) == 'string' and v[i] or ''
            local ok, a = pcall(re_find, val, pattern, 'jo')
            if ok and a then return tostring(k) .. '=' .. val:sub(1, 200) end
        end
    end
    return nil
end

local function url_cc_check(site, sr, path, ips, cfg)
    local dict = ngx.shared.wafpro_cc
    if not dict then return end
    for i = 1, #sr.ucc do
        local C = sr.ucc[i]
        if match_any({ C.path }, path) then
            local key = 'u:' .. site .. ':' .. C.id .. ':' .. ips
            local n = dict:incr(key, 1)
            if not n then dict:set(key, 1, C.cycle); n = 1 end
            if n > C.limit then
                dict:delete(key)
                ban(ips, tonumber(cfg.cc_def_block) or 600, site, 'url-cc', n)
                return deny(ips, site, 'url-cc', fmt('%s %d req / %ds (limit %d)', path, n, C.cycle, C.limit),
                            tonumber(cfg.cc_status) or 444)
            end
        end
    end
end

local function site_rules_check(site, sr, ctx, ips, cfg)
    local path = ctx.uri

    for i = 1, #sr.dpath do
        if match_any({ sr.dpath[i] }, path) then
            return deny(ips, site, 'deny-path', path, tonumber(cfg.black_status) or 444)
        end
    end

    if #sr.leech > 0 then
        local ext = path:lower():match('%.([%w]+)$')
        if ext then
            for i = 1, #sr.leech do
                local L = sr.leech[i]
                if L.exts[ext] then
                    local rh = referer_host()
                    if not rh then
                        if not L.allow_empty then
                            return deny(ips, site, 'hotlink', 'no referer', 403)
                        end
                    elseif not host_in(rh, state.site_domains[site] or {}) and not host_in(rh, L.domains) then
                        return deny(ips, site, 'hotlink', rh, 403)
                    end
                end
            end
        end
    end

    for i = 1, #sr.purl do
        local P = sr.purl[i]
        if match_any({ P.path }, path) then
            local v = ngx.req.get_uri_args(arg_limit())[P.param]
            if type(v) == 'table' then v = v[1] end
            if v ~= P.value then
                return deny(ips, site, 'protected-url', path, 403)
            end
        end
    end

    for i = 1, #sr.api do
        local A = sr.api[i]
        if match_any({ A.path }, path) then
            if next(A.methods) and not A.methods[(ctx.method or ''):lower()] then
                return deny(ips, site, 'api', 'method ' .. tostring(ctx.method), 405)
            end
            if A.per_min > 0 then
                local dict = ngx.shared.wafpro_cc
                if dict then
                    local key = 'a:' .. site .. ':' .. A.id .. ':' .. ips
                    local n = dict:incr(key, 1)
                    if not n then dict:set(key, 1, 60); n = 1 end
                    if n > A.per_min then
                        return deny(ips, site, 'api', fmt('%d req/min > %d', n, A.per_min), 429)
                    end
                end
            end
        end
    end

    -- URL request type: only these methods (allow) / never these (refuse)
    for i = 1, #sr.umethod do
        local U = sr.umethod[i]
        if match_any({ U.path }, path) then
            local m = (ctx.method or ''):lower()
            if (U.allow and not U.methods[m]) or (not U.allow and U.methods[m]) then
                return deny(ips, site, 'url-method', tostring(ctx.method) .. ' ' .. path,
                            tonumber(cfg.method_status) or 405)
            end
        end
    end

    -- URL filter: at this URL, a GET or POST parameter whose value contains
    -- the filter is refused
    for i = 1, #sr.ufilter do
        local F = sr.ufilter[i]
        if match_any({ F.path }, path) then
            local hit = args_hit(ngx.req.get_uri_args(arg_limit()), F.rule)
            if not hit and form_body(ctx) then hit = args_hit(body_args(ctx), F.rule) end
            if hit then
                ngx.ctx.wafpro_rx = F.rule
                return deny(ips, site, 'url-filter', hit, tonumber(cfg.get_status) or 403)
            end
        end
    end

    -- content replace happens in the body filter; remember it for this request
    if #sr.repl > 0 then ngx.ctx.wafpro_repl = sr.repl end
end

-- error messages that leak internals (SQL errors, PHP fatals, stack traces)
local LEAKS = { 'You have an error in your SQL syntax', 'Warning: mysql', 'Warning: mysqli', 'Warning: pg_',
                'PDOException', 'SQLSTATE[', 'Fatal error: ', 'Parse error: ', 'Stack trace:',
                'Uncaught Exception', 'ORA-0', 'Microsoft OLE DB', 'Unclosed quotation mark' }
local function esc_pat(x) return (x:gsub('[%^%$%(%)%%%.%[%]%*%+%-%?]', '%%%0')) end

-- does any pattern of a list match the path
local function path_in(list, path)
    return list and #list > 0 and match_any(list, path) ~= nil
end

-- ---------------- per-parameter semantic checks ----------------
--
-- Each parameter value is judged on its own (SQL / XSS / command syntax),
-- never the whole query string: unrelated fields side by side are not an
-- attack, and one field's quote must not "close" another's.

local function each_value(t, fn)
    for k, v in pairs(t or {}) do
        if type(k) == 'string' then
            local r1, r2 = fn(k, k)
            if r1 then return r1, r2 end
        end
        if type(v) == 'table' then
            for _, x in ipairs(v) do
                if type(x) == 'string' then
                    local r1, r2 = fn(k, x)
                    if r1 then return r1, r2 end
                end
            end
        elseif type(v) == 'string' then
            local r1, r2 = fn(k, v)
            if r1 then return r1, r2 end
        end
    end
end

-- string values of a JSON body, without a JSON library: every "..." literal
local function json_strings(body)
    local out, i, n = {}, 1, #body
    while i <= n and #out < 500 do
        local q = body:find('"', i, true)
        if not q then break end
        local j = q + 1
        while j <= n do
            local c = body:byte(j)
            if c == 92 then j = j + 2 elseif c == 34 then break else j = j + 1 end
        end
        out[#out + 1] = body:sub(q + 1, j - 1)
        i = j + 1
    end
    return out
end

local function semantic_check(ctx, kinds)
    local function judge(k, v)
        local kind, why = detect.check(v, kinds)
        if kind then return kind, tostring(k) .. '=' .. v:sub(1, 120) .. ' (' .. why .. ')' end
    end
    local kind, why = each_value(ngx.req.get_uri_args(arg_limit()), judge)
    if kind then return kind, why end
    local ba = body_args(ctx)
    if ba then
        kind, why = each_value(ba, judge)
        if kind then return kind, why end
    end
    local jb = json_body(ctx)
    if jb then
        for _, v in ipairs(json_strings(jb)) do
            kind, why = judge('json', v)
            if kind then return kind, why end
        end
    end
    local ck = ngx.var.http_cookie
    if ck then
        for name, val in ck:gmatch('([^=;%s]+)=([^;]*)') do
            kind, why = judge(name, ngx.unescape_uri(val))
            if kind then return kind, why end
        end
    end
end

-- weak password defense: a login form submitting one of the passwords every
-- brute-force list starts with
local WEAK = {}
for w in ([[123456 password 12345678 qwerty 123456789 12345 1234 111111 1234567 admin admin123
    123123 abc123 password1 root toor 000000 666666 888888 test test123 qwe123 1q2w3e4r 123qwe
    letmein welcome iloveyou 1qaz2wsx administrator passw0rd]]):gmatch('%S+') do WEAK[w] = true end
local PASS_FIELDS = { password = true, pass = true, pwd = true, passwd = true, user_pass = true,
                      log_pass = true, login_password = true }

-- a rule set as this site runs it (its own copy when rules are off here)
local function rx(sc, name)
    return (sc.rxs and sc.rxs[name]) or state['r_' .. name]
end

function _M.access()
    local cfg = state.cfg
    if not cfg or cfg.open == false then return end

    local host = ngx.var.host
    if not host then return end
    host = host:lower():gsub(':%d+$', ''):gsub('%.$', '')

    local site = resolve_site(host)
    if not site then return end        -- site not managed by us
    local sc = state.sites[site]
    if not sc or not sc.open then return end

    local ips = client_addr(sc)
    local kind, key, canon = parse_ip(ips)
    -- unparseable address (unix socket peer etc): nothing to decide on
    if not kind then return end
    ips = canon
    local client = { kind = kind, key = key }

    -- The self-test sends a secret header so it can be judged like a stranger
    -- even though it comes from this very server.
    local testing = state.test_token and state.test_token ~= '' and
                    ngx.var.http_x_wafpro_test == state.test_token

    -- loopback, LAN and this server itself always reachable, before any rule
    if testing then
        ngx.ctx.wafpro_testing = true
    else
        if in_set(state.lan, client) then return end
        if in_set(state.self_ip, client) then return end
    end
    if in_set(state.ip_white, client) then return end
    if in_set(state.ip_black, client) then
        return deny(ips, site, 'ip-black', ips, tonumber(cfg.black_status) or 444)
    end

    -- banned (auto-ban, CC, traffic block)
    local blocked = ngx.shared.wafpro_block
    if blocked and blocked:get(ips) then
        return deny(ips, site, 'banned', ips, tonumber(cfg.black_status) or 444)
    end

    -- answers from the code / captcha / slide verification pages
    if ngx.var.uri == VERIFY_PATH and ngx.var.request_method == 'POST' then
        return verify_answer(ips, ngx.var.http_user_agent)
    end

    -- known-malicious IP feed
    if cfg.mal_open and in_set(state.mal, client) then
        return deny(ips, site, 'malicious-ip', ips, tonumber(cfg.black_status) or 444)
    end

    -- datacenter (IDC) addresses: real visitors browse from home and mobile
    -- networks; cloud servers are where bots and scanners run. Verified
    -- search crawlers live in cloud ranges too, so they are let through.
    if sc.idc and in_set(state.idc, client) and not in_set(state.spider, client) then
        return deny(ips, site, 'idc', ips, tonumber(cfg.black_status) or 444)
    end

    local ua = ngx.var.http_user_agent
    -- UA whitelist (monitoring, payment callbacks...) skips everything below
    if ua and match_any(state.ua_white, ua) then return end
    if ua and match_any(state.ua_black, ua) then
        return deny(ips, site, 'ua-black', ua, tonumber(cfg.ua_status) or 403)
    end

    local uri = ngx.var.request_uri or ngx.var.uri or ''

    local sr = state.site_rules[site] or state.site_rules['*']
    if sr and #sr.ucc > 0 then url_cc_check(site, sr, ngx.var.uri or '', ips, cfg) end

    -- explicit allow: skip every check below for this path
    if match_any(state.url_white, uri) then return end

    local ctx = {
        client = client, ips = ips,
        method = ngx.var.request_method,
        uri = ngx.var.uri or '',
        request_uri = uri,
        args = ngx.var.args,
        ua = ua,
    }

    -- custom rules: user-defined, evaluated before the built-in filters so a
    -- custom allow can whitelist and a custom block can pre-empt them.
    if state.custom_by_site[site] or state.custom_by_site['*'] then
        local res = custom_check(site, ctx)
        if res == 'verify' then
            -- "Verification method": a browser proves itself once (cookie);
            -- non-page requests without the cookie are refused
            if not verified(ips, ua) then
                if wants_html() then return challenge(ips, site, ua, 'custom rule verification') end
                return deny(ips, site, 'challenge', 'custom rule verification', 403)
            end
        elseif res then
            return                                -- allow matched; deny already exited
        end
    end

    -- read-only mode: only page views reach the site
    if sc.readonly and ctx.method ~= 'GET' and ctx.method ~= 'HEAD' and ctx.method ~= 'OPTIONS' then
        return deny(ips, site, 'readonly', tostring(ctx.method), 403)
    end

    -- request method
    if next(state.methods) and not state.methods[(ctx.method or ''):lower()] then
        return deny(ips, site, 'method', ctx.method, tonumber(cfg.method_status) or 405)
    end

    -- header floods: real clients send a few dozen
    local max_h = tonumber(cfg.max_headers) or 800
    local _, herr = ngx.req.get_headers(max_h)
    if herr == 'truncated' then
        return deny(ips, site, 'header', fmt('more than %d headers', max_h), tonumber(cfg.header_status) or 403)
    end
    local qs = ngx.var.args
    if qs then
        local _, n = qs:gsub('&', '')
        if n + 1 > (tonumber(cfg.max_params) or 8000) then
            return deny(ips, site, 'get', fmt('%d query parameters', n + 1), tonumber(cfg.get_status) or 403)
        end
    end
    -- the same for a form body: only arg_limit() fields are decoded and
    -- judged, so a body padded past it must not get through at all
    if form_body(ctx) or ctx.body_err then
        if ctx.body_err then
            return deny(ips, site, 'post', ctx.body_err,
                        ctx.body_err_status or tonumber(cfg.post_status) or 403)
        end
        if (ctx.body_fields or 0) > arg_limit() then
            return deny(ips, site, 'post', fmt('%d form parameters', ctx.body_fields), tonumber(cfg.post_status) or 403)
        end
    end

    -- oversized headers (buffer-overflow probes, cache poisoning)
    for i = 1, #state.hdr_limits do
        local L = state.hdr_limits[i]
        local v = ngx.var['http_' .. L.h:gsub('-', '_')]
        if v and #v > L.max then
            return deny(ips, site, 'header', L.h .. ' (' .. #v .. 'B)',
                        tonumber(cfg.header_status) or 403)
        end
    end

    -- url blacklist
    if match_rx(state.url_black, uri) then
        return deny(ips, site, 'url-black', uri, tonumber(cfg.black_status) or 444)
    end

    -- URL keywords: forbidden words anywhere in the decoded request line
    if #state.url_keyword > 0 then
        local hit = match_rx(state.url_keyword, ngx.unescape_uri(uri))
        if hit then return deny(ips, site, 'url-keyword', hit, tonumber(cfg.black_status) or 444) end
    end

    -- oversized bodies (uploads are exempt: those have their own limits)
    if sc.body_max > 0 then
        local cl = tonumber(ngx.var.content_length or '')
        local ct = ngx.var.content_type or ''
        if cl and cl > sc.body_max * 1024 and not ct:lower():find('multipart/form%-data') then
            return deny(ips, site, 'http-package', fmt('%d bytes > %d KB', cl, sc.body_max), 413)
        end
    end

    if sr then site_rules_check(site, sr, ctx, ips, cfg) end

    -- extensions the site must never serve directly
    if next(sc.deny_ext) then
        local ext = ctx.uri:lower():match('%.([%w]+)$')
        if ext and sc.deny_ext[ext] then
            return deny(ips, site, 'deny-ext', ext, tonumber(cfg.black_status) or 444)
        end
    end

    -- no PHP execution under these paths (upload dirs etc)
    if #sc.php_path > 0 then
        local path = ctx.uri:lower()
        if path:find('.php', 1, true) then
            for i = 1, #sc.php_path do
                if path:find(sc.php_path[i], 1, true) == 1 then
                    return deny(ips, site, 'php-path', path, tonumber(cfg.black_status) or 444)
                end
            end
        end
    end

    -- region. IPv4 comes from the panel's GeoLite2 database, IPv6 from
    -- DB-IP's country list; a rule without IPv6 data skips IPv6 visitors
    -- rather than guessing (a "pass" rule would otherwise shut them all out).
    do
        local function region_apply(rs)
            if not rs then return end
            for i = 1, #rs do
                local r = rs[i]
                local hit
                if kind == 4 then
                    hit = in_ranges(r.ranges, key)
                elseif r.ranges6 then
                    hit = in_ranges6(r.ranges6, key)
                end
                -- intercept: listed areas blocked. pass: only listed get through.
                if hit ~= nil and ((r.typ == 'intercept' and hit) or (r.typ == 'pass' and not hit)) then
                    ngx.ctx.wafpro_page = r.page
                    return deny(ips, site, 'region:' .. r.typ, ips, r.status)
                end
            end
        end
        region_apply(state.region_by_site[site])
        region_apply(state.region_by_site['*'])
    end

    -- Spider pond: crawlers refused for this site (all of them when its
    -- pond is off), answered with the status set per crawler
    if ua and #state.spiders > 0 and (not sc.spider or next(sc.spider_map)) then
        local re_find = ngx.re.find
        for i = 1, #state.spiders do
            local sp = state.spiders[i]
            local ok, hit = pcall(re_find, ua, sp.rx, 'joi')
            if ok and hit then
                if not sc.spider then return deny(ips, site, 'spider', sp.name, 444) end
                local code = sc.spider_map[sp.name]
                if code then return deny(ips, site, 'spider', sp.name, code) end
                break
            end
        end
    end

    -- fake spider: claims to be a search engine but is not crawling from the
    -- IPs that engine publishes. Real crawlers are let through untouched.
    -- needs the verified list: read_all gives '' for an empty file, which is
    -- truthy, and then every real Googlebot was "fake"
    if sc.fake_spider and state.spider_ua and
       (#(state.spider.v4 or '') >= 8 or #(state.spider.v6 or '') >= 32) then
        if ua and match_any({ state.spider_ua }, ua) then
            if in_set(state.spider, client) then
                return                       -- verified crawler: skip the rest
            end
            return deny(ips, site, 'fake-spider', ua, tonumber(cfg.ua_status) or 403)
        end
    end

    -- user-agent
    if sc.ua then
        if match_rx(rx(sc, 'ua'), ua or '') then
            return deny(ips, site, 'user-agent', ua, tonumber(cfg.ua_status) or 403)
        end
    end

    -- Malicious Download Defense: probes for backups, source and secrets
    -- (.env, .git, dumps), matched on the path alone. Matching the raw
    -- request_uri let "/.env?x" slip past a "/\.env(/|$)" rule.
    if sc.download ~= false and match_rx(rx(sc, 'scan'), ngx.unescape_uri(ctx.uri)) then
        return deny(ips, site, 'scan', uri, tonumber(cfg.scan_status) or 444)
    end
    if sc.scan then
        -- Common Scanner Filtering Rules: what scanners leave in headers,
        -- cookies and parameters (names and values)
        local sb = state.scan_black
        if sb.header and sb.header ~= '' then
            local hs = ngx.req.get_headers(100)
            for k, v in pairs(hs) do
                if type(v) == 'table' then v = concat(v, ',') end
                local hit = match_any({ sb.header }, k) or match_any({ sb.header }, v)
                if hit then ngx.ctx.wafpro_rx = hit; return deny(ips, site, 'scan', k .. ': ' .. tostring(v):sub(1, 200), tonumber(cfg.scan_status) or 444) end
            end
        end
        if sb.cookie and sb.cookie ~= '' and ngx.var.http_cookie and match_rx({ sb.cookie }, ngx.var.http_cookie) then
            return deny(ips, site, 'scan', ngx.var.http_cookie:sub(1, 200), tonumber(cfg.scan_status) or 444)
        end
        if sb.args and sb.args ~= '' then
            local hit = (ngx.var.args and match_rx({ sb.args }, ngx.unescape_uri(ngx.var.args)))
            if not hit then
                local b = form_body(ctx)
                if b then hit = match_rx({ sb.args }, b) end
            end
            if hit then return deny(ips, site, 'scan', uri, tonumber(cfg.scan_status) or 444) end
        end
    end

    -- known exploits (virtual patches): decoded request line + form body
    if sc.nday and #rx(sc, 'nday') > 0 then
        local line = ngx.unescape_uri(uri):lower()
        local hit = match_rx(rx(sc, 'nday'), line)
        if not hit then
            local b = form_body(ctx)
            if b then hit = match_rx(rx(sc, 'nday'), b) end
        end
        if hit then return deny(ips, site, 'nday', hit, tonumber(cfg.get_status) or 403) end
    end

    -- semantic analysis (SQL / XSS / command / file paths), per parameter
    -- (global switch AND the site's; a sites.txt from before 2.2.3 has no
    -- per-site field, which counts as on)
    local rce = cfg.m_rce == true and sc.rce ~= false
    local kinds = { sqli = cfg.m_sqli == true and sc.sqli ~= false,
                    xss = cfg.m_xss == true and sc.xss ~= false, cmdi = rce, lfi = rce }
    if detect and (kinds.sqli or kinds.xss or rce) then
        local kind, why = semantic_check(ctx, kinds)
        if kind then
            local st = { sqli = cfg.sqli_status, xss = cfg.xss_status, cmdi = cfg.rce_status, lfi = cfg.rce_status }
            return deny(ips, site, kind, why, tonumber(st[kind]) or 403)
        end
    end

    -- weak password defense
    if cfg.weak_pass == true and ctx.method == 'POST' then
        local args = body_args(ctx)
        if args then
            for k, v in pairs(args) do
                if PASS_FIELDS[tostring(k):lower()] and type(v) == 'string' and WEAK[v:lower()] then
                    return deny(ips, site, 'weak-password', 'login with a common password', 403)
                end
            end
        end
    end

    -- query string: each parameter (name and value) on its own, decoded —
    -- a pattern matched across the whole string fires on text that spans
    -- two unrelated fields
    if sc.get and ngx.var.args then
        local k, v = each_value(ngx.req.get_uri_args(arg_limit()), regex_judge(rx(sc, 'get'), false))
        if k then
            return deny(ips, site, 'get', k .. '=' .. v, tonumber(cfg.get_status) or 403)
        end
    end

    -- cookie
    if sc.cookie then
        local ck = ngx.var.http_cookie
        if match_rx(rx(sc, 'cookie'), ck) then
            return deny(ips, site, 'cookie', ck, tonumber(cfg.cookie_status) or 403)
        end
    end

    -- body
    if ctx.method == 'POST' or ctx.method == 'PUT' or ctx.method == 'PATCH' then
        if sc.post then
            local body = form_body(ctx)
            if body then
                local k, v = each_value(body_args(ctx), regex_judge(rx(sc, 'post'), true))
                if k then
                    return deny(ips, site, 'post', k .. '=' .. v, tonumber(cfg.post_status) or 403)
                end
                -- a PHP/JSP file smuggled in as a base64 data: URI field
                if body:find('data:', 1, true) and
                   ngx.re.find(body, [[data:[^;,]{0,80}(php|jsp|x-httpd)[^;,]{0,40};base64,]], 'joi') then
                    return deny(ips, site, 'upload-ext', 'base64 data URI script', tonumber(cfg.post_status) or 403)
                end
            end
            -- JSON APIs carry the same payloads; JSON escapes (\u0027 for
            -- a quote) are decoded first so they cannot hide them
            local jb = json_body(ctx)
            if jb then
                local judge = regex_judge(rx(sc, 'post'), false)
                for _, v in ipairs(json_strings(jb)) do
                    local k, val = judge('json', v)
                    if k then
                        return deny(ips, site, 'post', k .. '=' .. val, tonumber(cfg.post_status) or 403)
                    end
                end
            end
        end

        -- upload extension filter
        --
        -- Only the filename= parts of a multipart header are inspected, never
        -- the file bodies: reading those would mean buffering every upload
        -- through lua. ngx.req.get_body_data() returns nil once nginx spills a
        -- large body to disk, which is exactly when we still want to catch a
        -- webshell — so the raw body is read from the temp file in that case.
        local ct = ngx.var.content_type or ''
        if (sc.php_guard or sc.form_strict) and ct:lower():find('multipart/form%-data') then
            local rule, why = inspect_multipart(sc, ct)
            if rule then
                return deny(ips, site, rule, why, tonumber(cfg.php2shell_status) or 403)
            end
        end
        if next(sc.upload_ext) and ct:lower():find('multipart/form%-data') then
            ngx.req.read_body()
            local body = ngx.req.get_body_data()
            if not body then
                local fp = ngx.req.get_body_file()
                if fp then
                    local f = io.open(fp, 'rb')
                    if f then
                        -- headers live at the front; cap the read so a big
                        -- upload cannot pull megabytes into memory
                        body = f:read(65536)
                        f:close()
                    end
                end
            end
            if body then
                for name in body:gmatch('filename="([^"]+)"') do
                    local ext = name:lower():match('%.([%w]+)%s*$')
                    if ext and sc.upload_ext[ext] then
                        return deny(ips, site, 'upload-ext', name,
                                    tonumber(cfg.post_status) or 403)
                    end
                end
            end
        end
    end

    -- sensitive words: forbidden strings/regex anywhere in the request line or
    -- urlencoded body. Global (not per site) — a leak/keyword blocklist.
    if #state.sensitive > 0 then
        local hay = uri
        local b = form_body(ctx)
        if b then hay = hay .. ' ' .. b end
        local hit = match_rx(state.sensitive, hay)
        if hit then return deny(ips, site, 'sensitive', hit, tonumber(cfg.black_status) or 444) end
    end

    -- response-phase work for this request (header/body filters read these)
    if cfg.info_leak == true and not is_static(ctx.uri) then ngx.ctx.wafpro_leak = true end
    if cfg.dirscan == true then ngx.ctx.wafpro_ip = ips; ngx.ctx.wafpro_site = site end

    -- WebSocket upgrades are long-lived and reconnect in bursts after a deploy;
    -- they went through every filter above, but must not eat the CC budget.
    local up = ngx.var.http_upgrade
    if up and up ~= '' then return end

    local static = is_static(ctx.uri)

    -- non-browser: page loads must prove they run JavaScript. Verified search
    -- crawlers returned earlier; assets and API calls are not challenged.
    local vpath = ctx.uri
    local exempt = sr and path_in(sr.vwhite, vpath)
    local page = not static and not exempt and wants_html()
    -- the verification method is chosen for Enhanced Mode; Standard Mode
    -- (URL CC defense, regional verification) always redirects (JS)
    local method = sc.cc_mode == 'enhanced' and sc.cc_verify or 'js'
    if page and not verified(ips, ua) then
        if sc.browser then return challenge(ips, site, ua, 'browser verification', 'browser') end
        -- URL enhancement mode: these pages always need the browser check
        if sr and path_in(sr.uverify, vpath) then return challenge(ips, site, ua, 'url verification', method) end
        if sc.cc_open then
            -- CC Enhanced Mode: every visitor verifies once
            if sc.cc_mode == 'enhanced' then return challenge(ips, site, ua, 'cc enhanced mode', method) end
            -- Regional verification: visitors from the chosen regions verify
            if sc.cvset then
                local hit = kind == 4 and in_ranges(sc.cvset.v4 or '', key) or
                            (kind == 6 and in_ranges6(sc.cvset.v6 or '', key))
                if hit then return challenge(ips, site, ua, 'regional verification', method) end
            end
        end
    end

    -- Dynamic encryption (Crawl Protection): HTML pages go out encrypted
    -- and are decoded by the browser
    if sc.enc and page then ngx.ctx.wafpro_enc = sc.enc_text ~= '' and sc.enc_text or true end

    -- rate-driven checks last: only clean requests count toward them.
    -- static assets are exempt from CC (config switch) — a page loads many.
    local skip_cc = cfg.static_protect ~= true and static
    local rate = (sc.cc_open or sc.wait or sc.smart_cc) and site_rate(site) or 0
    if sc.wait then wait_check(site, sc, ips, rate) end
    if sc.crawl then crawl_check(site, sc, ips, ua) end
    if sc.cc_open then
        -- Single IP Defense: requests per IP per day (static files only when
        -- "Include Static Resources" is on)
        if sc.cc_ipmax_open and sc.cc_ipmax > 0 and (sc.cc_ipmax_static or not static) then
            local dict = ngx.shared.wafpro_cc
            if dict then
                local k24 = 'd24:' .. site .. ':' .. ips
                local n = dict:incr(k24, 1)
                if not n then dict:set(k24, 1, 86400); n = 1 end
                if n > sc.cc_ipmax then
                    dict:delete(k24)
                    ban(ips, sc.cc_block, site, 'ip-max', n)
                    return deny(ips, site, 'ip-max', fmt('%d requests in 24h (limit %d)', n, sc.cc_ipmax),
                                tonumber(cfg.cc_status) or 444)
                end
            end
        end
    end
    if sc.cc_open and not skip_cc then
        -- URL CC defense: a visitor over the limit on a page is asked to
        -- verify (on that URL) instead of being banned; once verified it
        -- gets 4x the allowance, and only past that is it banned.
        -- automatic mode: a site taking more than cc_auto_limit requests in
        -- cc_auto_cycle seconds switches URL CC defense on for cc_auto_hold
        -- seconds, then falls back on its own
        if cfg.cc_auto == true and not sc.cc_url then
            local dict = ngx.shared.wafpro_cc
            if dict then
                local hot = dict:get('auto:' .. site)
                if not hot then
                    local ck = 'ar:' .. site
                    local n = dict:incr(ck, 1)
                    if not n then dict:set(ck, 1, tonumber(cfg.cc_auto_cycle) or 60); n = 1 end
                    if n > (tonumber(cfg.cc_auto_limit) or 3000) then
                        dict:set('auto:' .. site, 1, tonumber(cfg.cc_auto_hold) or 600)
                        hot = 1
                    end
                end
                if hot then sc = setmetatable({ cc_url = true }, { __index = sc }) end
            end
        end
        if sc.cc_url or sc.cc_mode == 'challenge' then
            if verified(ips, ua) then
                local saved = sc.cc_limit
                sc = setmetatable({ cc_limit = saved * 4 }, { __index = sc })
            elseif page then
                local dict = ngx.shared.wafpro_cc
                local n = dict and dict:get(cc_key(sc, site, ips)) or 0
                if n >= sc.cc_limit then
                    return challenge(ips, site, ua, 'cc url defense', method)
                end
            end
        end
        cc_check(site, sc, ips, rate)
    end

    -- traffic limit last of all — lowest priority, per the UI note
    traffic_check(site, ips, uri, ua)
end

-- ---------------- content replace (response body) ----------------
--
-- Only runs for a request whose site has replace rules (set in access), and
-- only on uncompressed HTML: everything else streams through untouched, so
-- SSE / SSR streaming / downloads are never buffered.

-- Directory scan defense: a client collecting 404s (probing for files that
-- do not exist) faster than dirscan_count per dirscan_time is banned.
local function dirscan_count()
    local ip = ngx.ctx.wafpro_ip
    if not ip or ngx.status ~= 404 then return end
    local cfg = state.cfg or {}
    local dict = ngx.shared.wafpro_cc
    if not dict then return end
    local key = 'd:' .. ip
    local n = dict:incr(key, 1)
    if not n then dict:set(key, 1, tonumber(cfg.dirscan_time) or 60); n = 1 end
    if n > (tonumber(cfg.dirscan_count) or 120) then
        dict:delete(key)
        ban(ip, tonumber(cfg.retry_time) or 600, ngx.ctx.wafpro_site or '', 'dir-scan', n)
        log_block(ip, ngx.ctx.wafpro_site or '', 'dir-scan', n .. ' not-found responses', 404)
    end
end

function _M.header_filter()
    dirscan_count()
    local repl = ngx.ctx.wafpro_repl
    if not repl and not ngx.ctx.wafpro_leak and not ngx.ctx.wafpro_enc then return end
    local ct = ngx.header['Content-Type'] or ''
    if type(ct) == 'table' then ct = ct[1] or '' end
    local enc = ngx.header['Content-Encoding']
    if not ct:lower():find('text/html', 1, true) or (enc and enc ~= '' and enc ~= 'identity') then
        ngx.ctx.wafpro_repl = nil
        ngx.ctx.wafpro_leak = nil
        ngx.ctx.wafpro_enc = nil
        return
    end
    -- only a normal page is encrypted; redirects and errors pass as they are
    if ngx.status ~= 200 then ngx.ctx.wafpro_enc = nil end
    if not ngx.ctx.wafpro_repl and not ngx.ctx.wafpro_leak and not ngx.ctx.wafpro_enc then return end
    -- the body length changes, so the upstream's length no longer applies
    ngx.header['Content-Length'] = nil
    ngx.ctx.wafpro_buf = {}
end

local MAX_BUFFER = 4 * 1048576

-- Dynamic encryption: the page is XORed with a key made for this one
-- response and sent as base64 inside a small loader that decodes and writes
-- it. Every visit gets different bytes; a client that does not run the
-- script sees only the loader. text: what the loader shows meanwhile.
local bxor = require('bit').bxor
local function encrypt_page(body, text)
    local klen = 16
    local key = {}
    for i = 1, klen do key[i] = math.random(1, 255) end
    local out, n = {}, #body
    local CH = 4096
    for i = 1, n, CH do
        local bytes = { byte(body, i, math.min(i + CH - 1, n)) }
        for j = 1, #bytes do
            bytes[j] = bxor(bytes[j], key[(i + j - 2) % klen + 1])
        end
        out[#out + 1] = char(unpack(bytes))
    end
    local kstr = {}
    for i = 1, klen do kstr[i] = tostring(key[i]) end
    local msg = text == true and 'Loading...' or html_esc(text)
    return '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" ' ..
        'content="width=device-width,initial-scale=1"><title></title></head><body>' ..
        '<div style="font:14px sans-serif;color:#999;text-align:center;margin-top:20vh">' .. msg .. '</div>' ..
        '<script>(function(){var k=[' .. concat(kstr, ',') .. '],d=atob("' .. ngx.encode_base64(concat(out)) .. '"),' ..
        'b=new Uint8Array(d.length);for(var i=0;i<d.length;i++)b[i]=d.charCodeAt(i)^k[i%' .. klen .. '];' ..
        'var h=new TextDecoder("utf-8").decode(b);document.open();document.write(h);document.close()})()</script>' ..
        '</body></html>'
end

function _M.body_filter()
    local buf = ngx.ctx.wafpro_buf
    if not buf then return end
    local chunk, eof = ngx.arg[1], ngx.arg[2]
    if chunk and chunk ~= '' then
        buf[#buf + 1] = chunk
        ngx.ctx.wafpro_size = (ngx.ctx.wafpro_size or 0) + #chunk
    end
    -- a page past the cap is passed on as-is rather than held in memory
    if (ngx.ctx.wafpro_size or 0) > MAX_BUFFER then
        ngx.arg[1] = concat(buf)
        ngx.ctx.wafpro_buf = nil
        return
    end
    if not eof then
        ngx.arg[1] = nil
        return
    end
    local body = concat(buf)
    if ngx.ctx.wafpro_leak then
        for _, sig in ipairs(LEAKS) do
            if body:find(sig, 1, true) then
                body = body:gsub(esc_pat(sig) .. '[^<\n]*', '[error details hidden by the firewall]')
            end
        end
    end
    for _, r in ipairs(ngx.ctx.wafpro_repl or {}) do
        local from, to, out, pos = r.from, r.to, {}, 1
        while true do
            local s, e = body:find(from, pos, true)
            if not s then break end
            out[#out + 1] = body:sub(pos, s - 1)
            out[#out + 1] = to
            pos = e + 1
        end
        out[#out + 1] = body:sub(pos)
        body = concat(out)
    end
    if ngx.ctx.wafpro_enc then body = encrypt_page(body, ngx.ctx.wafpro_enc) end
    ngx.arg[1] = body
    ngx.ctx.wafpro_buf = nil
end

return _M
