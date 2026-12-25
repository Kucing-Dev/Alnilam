// Mesin inspeksi: menemukan nilai URL di request lalu memvalidasinya.
module alnilam::inspect;
import alnilam::util;
import alnilam::ipcheck;
import alnilam::sys;

struct Verdict
{
    bool blocked;
    ZString reason;
    char[256] sample;
    usz sample_len;
}

char[65536] g_a;
char[65536] g_b;
char[65536] g_name;
char[65536] g_val;
char[65536] g_str;

char[256][32] g_allow;
usz[32] g_allow_len;
usz g_allow_count;

fn bool allow_host(char[] h)
{
    if (g_allow_count >= 32 || h.len == 0 || h.len > 255) return false;
    g_allow[g_allow_count][:h.len] = h[..];
    g_allow_len[g_allow_count++] = h.len;
    return true;
}

fn bool is_allowed(char[] h)
{
    for (usz i = 0; i < g_allow_count; i++)
    {
        if (util::ieq(h, g_allow[i][:g_allow_len[i]])) return true;
    }
    return false;
}

fn void block(Verdict* v, ZString reason, char[] sample)
{
    if (v.blocked) return;
    v.blocked = true;
    v.reason = reason;
    usz n = sample.len < 200 ? sample.len : 200;
    for (usz i = 0; i < n; i++)
    {
        // cegah injeksi escape sequence ke terminal
        v.sample[i] = (sample[i] >= 32 && sample[i] < 127) ? sample[i] : '.';
    }
    v.sample_len = n;
}

// Host berbentuk angka wajib dotted-quad desimal kanonik.
fn bool numeric_trick(char[] h)
{
    usz start = 0;
    for (usz i = 0; i < h.len; i++)
    {
        if (h[i] == '.') start = i + 1;
    }
    char[] last = h[start : h.len - start];
    bool numeric = last.len > 0;
    foreach (c : last)
    {
        if (c < '0' || c > '9') numeric = false;
    }
    if (util::istarts(last, "0x")) numeric = true;
    if (!numeric) return false;

    int parts = 0;
    usz from = 0;
    for (usz i = 0; i <= h.len; i++)
    {
        if (i < h.len && h[i] != '.') continue;
        char[] p = h[from : i - from];
        if (p.len == 0 || p.len > 3 || (p.len > 1 && p[0] == '0')) return true;
        int n = 0;
        foreach (c : p)
        {
            if (c < '0' || c > '9') return true;
            n = n * 10 + (c - '0');
        }
        if (n > 255) return true;
        parts++;
        from = i + 1;
    }
    return parts != 4;
}

fn void check_resolved(Verdict* v, char[] host, char[] sample)
{
    char[256] z;
    z[:host.len] = host[..];
    z[host.len] = 0;
    sys::AddrInfo hints;
    hints.socktype = sys::SOCK_STREAM;
    sys::AddrInfo* res;
    if (sys::getaddrinfo(&z[0], null, &hints, &res) != 0)
    {
        block(v, "host tidak bisa di-resolve", sample);
        return;
    }
    for (sys::AddrInfo* p = res; p != null; p = p.next)
    {
        if (p.family == sys::AF_INET)
        {
            if (ipcheck::blocked_v4(p.addr[4:4])) block(v, "tujuan IPv4 internal/khusus", sample);
        }
        else if (p.family == sys::AF_INET6)
        {
            if (ipcheck::blocked_v6(p.addr[8:16])) block(v, "tujuan IPv6 internal/khusus", sample);
        }
        else
        {
            block(v, "keluarga alamat tidak dikenal", sample);
        }
    }
    sys::freeaddrinfo(res);
}

fn void check_url(Verdict* v, char[] url)
{
    foreach (c : url)
    {
        if (c <= ' ' || c >= 127) { block(v, "karakter kontrol/spasi/non-ASCII di URL", url); return; }
        if (c == '\\') { block(v, "backslash di URL", url); return; }
    }

    char[] rest = url;
    if (util::istarts(rest, "http://"))
    {
        rest = rest[7 : rest.len - 7];
    }
    else if (util::istarts(rest, "https://"))
    {
        rest = rest[8 : rest.len - 8];
    }
    else if (util::istarts(rest, "//"))
    {
        rest = rest[2 : rest.len - 2];
    }
    else if (util::find(rest, ":/") >= 0 || util::istarts(rest, "http:") || util::istarts(rest, "https:"))
    {
        block(v, "skema tidak diizinkan / format rusak", url);
        return;
    }

    usz end = 0;
    while (end < rest.len && rest[end] != '/' && rest[end] != '?' && rest[end] != '#') end++;
    char[] auth = rest[:end];
    foreach (c : auth)
    {
        if (c == '@') { block(v, "userinfo (@) di URL", url); return; }
        if (c == '%') { block(v, "encoding tersisa di host", url); return; }
    }

    char[] host = auth;
    char[] port;
    if (auth.len > 0 && auth[0] == '[')
    {
        usz close = 1;
        while (close < auth.len && auth[close] != ']') close++;
        if (close >= auth.len) { block(v, "literal IPv6 rusak", url); return; }
        host = auth[1 : close - 1];
        port = auth[close + 1 : auth.len - close - 1];
        if (port.len > 0 && port[0] != ':') { block(v, "authority rusak", url); return; }
    }
    else
    {
        for (usz i = 0; i < auth.len; i++)
        {
            if (auth[i] == ':')
            {
                host = auth[:i];
                port = auth[i : auth.len - i];
                break;
            }
        }
    }
    for (usz i = 1; i < port.len; i++)
    {
        if (port[i] < '0' || port[i] > '9') { block(v, "port tidak valid", url); return; }
    }
    if (host.len > 0 && host[host.len - 1] == '.') host = host[:host.len - 1];
    if (host.len == 0 || host.len > 253) { block(v, "host kosong/terlalu panjang", url); return; }
    if (is_allowed(host)) return;
    if (numeric_trick(host)) { block(v, "penulisan IP disamarkan", url); return; }
    check_resolved(v, host, url);
}

const String[] EXACT_NAMES = { "url", "uri", "link", "href", "src", "source", "dest", "destination",
    "target", "host", "domain", "callback", "webhook", "redirect", "next", "return", "feed", "proxy",
    "endpoint", "fetch", "image", "avatar" };

fn bool url_param(char[] name)
{
    if (util::iends(name, "url") || util::iends(name, "uri")
        && (name.len == 3 || util::iends(name, "_uri") || util::iends(name, "-uri"))) return true;
    foreach (e : EXACT_NAMES)
    {
        if (util::ieq(name, (char[])e)) return true;
        if (name.len > e.len && util::iends(name, (char[])e))
        {
            char sep = name[name.len - e.len - 1];
            if (sep == '_' || sep == '-' || sep == '.' || sep == '[') return true;
        }
    }
    return false;
}

// Periksa satu nilai (sudah di-decode sekali); decode lanjutan untuk double encoding.
fn void check_value(Verdict* v, char[] name, char[] value)
{
    char[] a = g_a[..];
    char[] b = g_b[..];
    if (value.len > a.len) { block(v, "nilai parameter terlalu besar", name); return; }
    usz n = value.len;
    a[:n] = value[..];
    for (int round = 0; round < 3; round++)
    {
        usz m = util::pct_decode(a[:n], b[..], false);
        if (m == n) break;
        a[:m] = b[:m];
        n = m;
    }
    char[] s = util::trim(a[:n]);
    if (s.len == 0) return;

    bool scheme = util::istarts(s, "//") || util::istarts(s, "http:") || util::istarts(s, "https:")
        || util::istarts(s, "file:") || util::istarts(s, "gopher:") || util::istarts(s, "dict:")
        || util::istarts(s, "ftp:") || util::istarts(s, "\\\\");
    if (scheme) { check_url(v, s); return; }

    if (url_param(name))
    {
        // path relatif biasa ("/home") aman; "/\evil" tidak
        if (s[0] == '/' && (s.len == 1 || s[1] != '\\')) return;
        check_url(v, s);
        return;
    }

    // URL yang tertanam di dalam teks bebas
    for (usz i = 0; i + 3 <= s.len && !v.blocked; i++)
    {
        if (s[i : 3] != "://") continue;
        usz from = i;
        while (from > 0 && s[from - 1] > ' ' && s[from - 1] != '"' && s[from - 1] != '\'' && s[from - 1] != '(') from--;
        usz to = i + 3;
        while (to < s.len && s[to] > ' ' && s[to] != '"' && s[to] != '\'' && s[to] != ')') to++;
        check_url(v, s[from : to - from]);
    }
}

// Query string atau body x-www-form-urlencoded.
fn void check_pairs(Verdict* v, char[] data)
{
    char[] name = g_name[..];
    char[] val = g_val[..];
    usz from = 0;
    int count = 0;
    for (usz i = 0; i <= data.len && !v.blocked; i++)
    {
        if (i < data.len && data[i] != '&' && data[i] != ';') continue;
        char[] pair = data[from : i - from];
        from = i + 1;
        if (pair.len == 0) continue;
        if (++count > 200) { block(v, "terlalu banyak parameter", pair); return; }
        usz eq = 0;
        while (eq < pair.len && pair[eq] != '=') eq++;
        if (eq == pair.len)
        {
            usz m = util::pct_decode(pair, val[..], true);
            check_value(v, "", val[:m]);
            continue;
        }
        usz nl = util::pct_decode(pair[:eq], name[..], true);
        usz vl = util::pct_decode(pair[eq + 1 : pair.len - eq - 1], val[..], true);
        check_value(v, name[:nl], val[:vl]);
    }
}

// Pemindai string JSON: unescape setiap string, ingat key terakhir.
fn void check_json(Verdict* v, char[] j)
{
    char[] str = g_str[..];
    char[256] key;
    usz key_len = 0;
    int count = 0;
    for (usz i = 0; i < j.len && !v.blocked; i++)
    {
        if (j[i] != '"') continue;
        usz o = 0;
        for (i++; i < j.len && j[i] != '"'; i++)
        {
            char c = j[i];
            if (c == '\\' && i + 1 < j.len)
            {
                c = j[++i];
                switch (c)
                {
                    case 'n': c = '\n';
                    case 't': c = '\t';
                    case 'r': c = '\r';
                    case 'b': c = 8;
                    case 'f': c = 12;
                    case 'u':
                        if (i + 4 >= j.len) { block(v, "JSON escape rusak", j); return; }
                        int code = 0;
                        for (int k = 0; k < 4; k++)
                        {
                            int h = util::hexval(j[++i]);
                            if (h < 0) { block(v, "JSON escape rusak", j); return; }
                            code = code * 16 + h;
                        }
                        c = code < 128 ? (char)code : (char)0x80;
                    default: break;
                }
            }
            if (o >= str.len) { block(v, "string JSON terlalu besar", key[:key_len]); return; }
            str[o++] = c;
        }
        if (i >= j.len) { block(v, "JSON tidak lengkap", j); return; }
        if (++count > 2000) { block(v, "JSON terlalu kompleks", key[:key_len]); return; }

        usz k = i + 1;
        while (k < j.len && j[k] <= ' ') k++;
        if (k < j.len && j[k] == ':')
        {
            key_len = o < key.len ? o : key.len;
            key[:key_len] = str[:key_len];
            // key bisa membawa URL juga
            check_value(v, "", str[:o]);
        }
        else
        {
            check_value(v, key[:key_len], str[:o]);
        }
    }
}
