// Parsing HTTP yang ketat dan penerusan ke upstream.
module alnilam::proxy;
import std::io;
import alnilam::sys;
import alnilam::util;
import alnilam::inspect;
import alnilam::ui;
import alnilam::tls;
import alnilam::guard;
import alnilam::egress;

const usz MAX_HEAD = 16384;
const usz MAX_BODY = 65536;

// Buffer global: aman karena tiap koneksi diproses di proses fork sendiri.
char[MAX_HEAD + MAX_BODY] g_in;
char[MAX_HEAD + 1024] g_out;

struct Config
{
    ZString listen_host;
    ZString listen_port;
    ZString up_host;
    ZString up_port;
    bool monitor;
    bool up_tls;
    bool preserve_host;
    bool egress;
    String authority;   // host[:port] persis seperti di URL upstream
}

fn bool send_all(int fd, char[] data)
{
    usz off = 0;
    while (off < data.len)
    {
        long n = sys::send(fd, &data[off], data.len - off, sys::MSG_NOSIGNAL);
        if (n <= 0) return false;
        off += (usz)n;
    }
    return true;
}

fn void reply(int fd, String status)
{
    char[512] buf;
    String r = (String)io::bprintf(&buf, "HTTP/1.1 %s\r\nServer: Alnilam\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s\n",
        status, status.len + 1, status)!!;
    send_all(fd, (char[])r);
}

fn void set_timeout(int fd, long sec)
{
    sys::TimeVal tv = { sec, 0 };
    sys::setsockopt(fd, sys::SOL_SOCKET, sys::SO_RCVTIMEO, &tv, 16);
    sys::setsockopt(fd, sys::SOL_SOCKET, sys::SO_SNDTIMEO, &tv, 16);
}

fn int open_socket(ZString host, ZString port, bool server)
{
    sys::AddrInfo hints;
    hints.socktype = sys::SOCK_STREAM;
    if (server) hints.flags = sys::AI_PASSIVE;
    sys::AddrInfo* res;
    if (sys::getaddrinfo((char*)host, (char*)port, &hints, &res) != 0) return -1;
    defer sys::freeaddrinfo(res);
    for (sys::AddrInfo* p = res; p != null; p = p.next)
    {
        int fd = sys::socket(p.family, p.socktype, p.protocol);
        if (fd < 0) continue;
        if (server)
        {
            int one = 1;
            sys::setsockopt(fd, sys::SOL_SOCKET, sys::SO_REUSEADDR, &one, 4);
            if (sys::bind(fd, p.addr, p.addrlen) == 0 && sys::listen(fd, 128) == 0) return fd;
        }
        else
        {
            set_timeout(fd, 15);
            if (sys::connect(fd, p.addr, p.addrlen) == 0) return fd;
        }
        sys::close(fd);
    }
    return -1;
}

fn bool hop_header(char[] n)
{
    return util::ieq(n, "connection") || util::ieq(n, "keep-alive") || util::ieq(n, "proxy-connection")
        || util::ieq(n, "te") || util::ieq(n, "trailer") || util::ieq(n, "upgrade")
        || util::ieq(n, "expect") || util::ieq(n, "http2-settings") || util::ieq(n, "proxy-authorization");
}

fn void handle(int client, Config* cfg)
{
    char[] in = g_in[..];
    char[] out = g_out[..];
    usz have = 0;
    long head_end = -1;
    while (head_end < 0)
    {
        if (have >= MAX_HEAD) { reply(client, "431 Header Too Large"); return; }
        long n = sys::recv(client, &in[have], MAX_HEAD - have, 0);
        if (n <= 0) return;
        have += (usz)n;
        head_end = util::find(in[:have], "\r\n\r\n");
    }
    usz hlen = (usz)head_end + 2;      // termasuk CRLF baris terakhir
    usz body_at = (usz)head_end + 4;

    // CR/LF tunggal dan NUL ditolak (request smuggling)
    for (usz i = 0; i < hlen; i++)
    {
        if (in[i] == 0 || (in[i] == '\n' && (i == 0 || in[i - 1] != '\r')) || (in[i] == '\r' && in[i + 1] != '\n'))
        {
            reply(client, "400 Bad Request");
            return;
        }
    }

    inspect::Verdict v;
    usz line_end = (usz)util::find(in[:hlen], "\r\n");
    char[] line = in[:line_end];
    long s1 = util::find(line, " ");
    if (s1 <= 0) { reply(client, "400 Bad Request"); return; }
    char[] method = line[:(usz)s1];
    char[] after = line[(usz)s1 + 1 : line.len - (usz)s1 - 1];
    long s2 = util::find(after, " ");
    if (s2 <= 0) { reply(client, "400 Bad Request"); return; }
    char[] target = after[:(usz)s2];
    char[] version = after[(usz)s2 + 1 : after.len - (usz)s2 - 1];
    if (target[0] != '/' || !util::istarts(version, "HTTP/1.") || version.len != 8)
    {
        reply(client, "400 Bad Request");
        return;
    }

    usz olen = 0;
    char[] first = in[:line_end + 2];
    out[:first.len] = first[..];
    olen = first.len;

    usz content_len = 0;
    int cl_count = 0;
    char[] ctype;
    usz pos = line_end + 2;
    while (pos < hlen)
    {
        usz e = pos + (usz)util::find(in[pos : hlen - pos], "\r\n");
        char[] h = in[pos : e - pos];
        pos = e + 2;
        long c = util::find(h, ":");
        if (c <= 0 || h[0] <= ' ' || h[(usz)c - 1] <= ' ') { reply(client, "400 Bad Request"); return; }
        char[] name = h[:(usz)c];
        char[] val = util::trim(h[(usz)c + 1 : h.len - (usz)c - 1]);

        if (util::ieq(name, "transfer-encoding")) { reply(client, "501 Transfer-Encoding Not Supported"); return; }
        if (util::ieq(name, "content-encoding") && !util::ieq(val, "identity")) { reply(client, "415 Compressed Body Not Supported"); return; }
        if (util::ieq(name, "content-length"))
        {
            if (++cl_count > 1 || val.len == 0) { reply(client, "400 Bad Content-Length"); return; }
            foreach (d : val)
            {
                if (d < '0' || d > '9') { reply(client, "400 Bad Content-Length"); return; }
                content_len = content_len * 10 + (usz)(d - '0');
                if (content_len > MAX_BODY) { reply(client, "413 Payload Too Large"); return; }
            }
        }
        if (util::ieq(name, "content-type"))
        {
            if (ctype.len > 0) { reply(client, "400 Duplicate Content-Type"); return; }
            ctype = val;
        }
        if (util::istarts(name, "x-") && (util::find(val, "://") >= 0 || util::find(name, "url") >= 0))
        {
            inspect::check_value(&v, name, val);
        }
        if (hop_header(name)) continue;
        if (!cfg.preserve_host && util::ieq(name, "host")) continue;
        out[olen : h.len] = h[..];
        olen += h.len;
        out[olen] = 13;
        out[olen + 1] = 10;
        olen += 2;
    }
    if (!cfg.preserve_host)
    {
        char[320] hbuf;
        String hh = (String)io::bprintf(&hbuf, "Host: %s\r\n", cfg.authority)!!;
        out[olen : hh.len] = hh[..];
        olen += hh.len;
    }
    String tail = "Connection: close\r\n\r\n";
    out[olen : tail.len] = tail[..];
    olen += tail.len;

    while (have < body_at + content_len)
    {
        long n = sys::recv(client, &in[have], body_at + content_len - have, 0);
        if (n <= 0) return;
        have += (usz)n;
    }
    char[] body = in[body_at : content_len];

    // Path dan query
    long q = util::find(target, "?");
    char[] path = q < 0 ? target : target[:(usz)q];
    inspect::check_value(&v, "", path);
    if (q >= 0) inspect::check_pairs(&v, target[(usz)q + 1 : target.len - (usz)q - 1]);

    if (content_len > 0)
    {
        if (util::istarts(ctype, "application/x-www-form-urlencoded"))
        {
            inspect::check_pairs(&v, body);
        }
        else if (util::istarts(ctype, "application/json") || util::find(ctype, "+json") >= 0)
        {
            inspect::check_json(&v, body);
        }
        else
        {
            // fail-closed: format yang tidak bisa diperiksa ditolak
            inspect::block(&v, "Content-Type body tidak bisa diperiksa", ctype);
        }
    }

    ui::log_request(&v, method, path, cfg.monitor);
    guard::log_json(&v, method, target, cfg.monitor);
    if (v.blocked && !cfg.monitor) { reply(client, "403 Forbidden by Alnilam"); return; }

    int up = open_socket(cfg.up_host, cfg.up_port, false);
    if (up < 0) { reply(client, "502 Bad Gateway"); return; }
    defer sys::close(up);
    void* ssl = null;
    if (cfg.up_tls)
    {
        ssl = tls::open(up, cfg.up_host);
        if (ssl == null) { reply(client, "502 Upstream TLS Failed"); return; }
    }
    if (!up_send(up, ssl, out[:olen])) return;
    if (content_len > 0 && !up_send(up, ssl, body)) return;
    relay(client, up, ssl, cfg);
}

fn bool up_send(int up, void* ssl, char[] data)
{
    if (ssl == null) return send_all(up, data);
    return tls::write(ssl, &data[0], (int)data.len) == (int)data.len;
}

fn long up_recv(int up, void* ssl, char[] buf)
{
    if (ssl == null) return sys::recv(up, &buf[0], buf.len, 0);
    return tls::read(ssl, &buf[0], (int)buf.len);
}

// Teruskan respons; Location yang menunjuk ke upstream dijadikan relatif
// supaya browser tetap lewat WAF.
fn void relay(int client, int up, void* ssl, Config* cfg)
{
    char[] buf = g_in[..];
    usz have = 0;
    long end = -1;
    while (end < 0 && have < buf.len)
    {
        long n = up_recv(up, ssl, buf[have : buf.len - have]);
        if (n <= 0) break;
        have += (usz)n;
        end = util::find(buf[:have], "\r\n\r\n");
    }
    if (have == 0) { reply(client, "502 Bad Gateway"); return; }
    usz sent = 0;
    if (end >= 0)
    {
        usz pos = 0;
        while (pos < (usz)end)
        {
            usz e = pos + (usz)util::find(buf[pos : have - pos], "\r\n");
            char[] line = buf[pos : e - pos];
            pos = e + 2;
            if (!util::istarts(line, "location:")) continue;
            char[] val = util::trim(line[9 : line.len - 9]);
            usz skip = 0;
            if (util::istarts(val, "https://"))
            {
                skip = 8;
            }
            else
            {
                if (util::istarts(val, "http://")) skip = 7;
            }
            if (skip == 0) continue;
            char[] rest = val[skip : val.len - skip];
            usz alen = cfg.authority.len;
            if (rest.len <= alen || !util::istarts(rest, (char[])cfg.authority) || rest[alen] != '/') continue;
            char[] path = rest[alen : rest.len - alen];
            if (path.len > 1 && path[1] == '/') continue;
            usz at = (usz)(line.ptr - buf.ptr);
            if (!send_all(client, buf[sent : at - sent])) return;
            if (!send_all(client, "Location: ") || !send_all(client, path)) return;
            sent = e;
        }
    }
    if (!send_all(client, buf[sent : have - sent])) return;
    while (true)
    {
        long n = up_recv(up, ssl, buf);
        if (n <= 0) break;
        if (!send_all(client, buf[:(usz)n])) break;
    }
}

fn int serve(Config* cfg)
{
    int srv = open_socket(cfg.listen_host, cfg.listen_port, true);
    if (srv < 0)
    {
        io::eprintfn("gagal listen di %s:%s", cfg.listen_host, cfg.listen_port);
        return 1;
    }
    guard::drop_privileges();
    ui::ready(cfg.listen_host, cfg.listen_port, cfg.up_host, cfg.up_port, cfg.monitor);
    while (true)
    {
        char[128] sa;
        uint salen = 128;
        int client = sys::accept(srv, &sa[0], &salen);
        if (client < 0) continue;
        if (!guard::admit(sa[..]))
        {
            reply(client, "429 Too Many Requests");
            sys::close(client);
            continue;
        }
        sys::fflush(null);
        int pid = sys::fork();
        if (pid == 0)
        {
            sys::signal(13, (void*)(uptr)1);   // abaikan SIGPIPE
            sys::close(srv);
            sys::alarm(60);              // batas total per koneksi (anti slowloris)
            set_timeout(client, 10);
            if (cfg.egress)
            {
                sys::alarm(300);
                egress::handle(client, cfg);
            }
            else
            {
                handle(client, cfg);
            }
            sys::close(client);
            sys::fflush(null);
            sys::_exit(0);
        }
        if (pid > 0) guard::g_active++;
        sys::close(client);
    }
}
