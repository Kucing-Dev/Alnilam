// Egress Guard: forward proxy sisi aplikasi. IP diperiksa lalu DIPAKAI langsung
// (pinning) sehingga DNS rebinding tidak bisa menukar tujuan.
module alnilam::egress;
import std::io;
import alnilam::sys;
import alnilam::util;
import alnilam::ipcheck;
import alnilam::inspect;
import alnilam::guard;
import alnilam::proxy;
import alnilam::ui;

struct PollFd { int fd; short events; short revents; }
extern fn int poll(PollFd* fds, ulong n, int timeout) @cname("poll");

fn int connect_pinned(char[] host, char[] port, inspect::Verdict* v)
{
    char[256] h;
    char[8] p;
    if (host.len == 0 || host.len > 253 || port.len == 0 || port.len > 5) { inspect::block(v, "tujuan tidak valid", host); return -1; }
    h[:host.len] = host[..];
    p[:port.len] = port[..];
    bool allowed = inspect::is_allowed(host);
    if (!allowed && !(util::ieq(port, "80") || util::ieq(port, "443"))) { inspect::block(v, "port tidak diizinkan", port); return -1; }
    if (!allowed && inspect::numeric_trick(host)) { inspect::block(v, "penulisan IP disamarkan", host); return -1; }
    sys::AddrInfo hints;
    hints.socktype = sys::SOCK_STREAM;
    sys::AddrInfo* res;
    if (sys::getaddrinfo(&h[0], &p[0], &hints, &res) != 0) { inspect::block(v, "host tidak bisa di-resolve", host); return -1; }
    defer sys::freeaddrinfo(res);
    if (!allowed)
    {
        for (sys::AddrInfo* a = res; a != null; a = a.next)
        {
            bool bad = true;
            if (a.family == sys::AF_INET) bad = ipcheck::blocked_v4(a.addr[4:4]);
            if (a.family == sys::AF_INET6) bad = ipcheck::blocked_v6(a.addr[8:16]);
            if (bad) { inspect::block(v, "tujuan internal/khusus", host); return -1; }
        }
    }
    for (sys::AddrInfo* a = res; a != null; a = a.next)
    {
        int fd = sys::socket(a.family, a.socktype, a.protocol);
        if (fd < 0) continue;
        proxy::set_timeout(fd, 30);
        if (sys::connect(fd, a.addr, a.addrlen) == 0) return fd;
        sys::close(fd);
    }
    return -1;
}

fn void tunnel(int a, int b)
{
    char[16384] buf @noinit;
    PollFd[2] f = { { a, 1, 0 }, { b, 1, 0 } };
    while (poll(&f[0], 2, 30000) > 0)
    {
        for (int i = 0; i < 2; i++)
        {
            if (f[i].revents == 0) continue;
            long n = sys::recv(f[i].fd, &buf[0], buf.len, 0);
            if (n <= 0 || !proxy::send_all(f[1 - i].fd, buf[:(usz)n])) return;
        }
    }
}

fn void handle(int client, proxy::Config* cfg)
{
    char[16384] in @noinit;
    usz have = 0;
    long end = -1;
    while (end < 0)
    {
        if (have >= in.len) { proxy::reply(client, "431 Header Too Large"); return; }
        long n = sys::recv(client, &in[have], in.len - have, 0);
        if (n <= 0) return;
        have += (usz)n;
        end = util::find(in[:have], "\r\n\r\n");
    }
    usz line_end = (usz)util::find(in[:have], "\r\n");
    char[] line = in[:line_end];
    long s1 = util::find(line, " ");
    if (s1 <= 0) { proxy::reply(client, "400 Bad Request"); return; }
    char[] method = line[:(usz)s1];
    char[] after = line[(usz)s1 + 1 : line.len - (usz)s1 - 1];
    long s2 = util::find(after, " ");
    if (s2 <= 0) { proxy::reply(client, "400 Bad Request"); return; }
    char[] target = after[:(usz)s2];
    bool is_connect = util::ieq(method, "CONNECT");

    char[] auth = target;
    char[] path = "/";
    if (!is_connect)
    {
        if (!util::istarts(target, "http://")) { proxy::reply(client, "400 Bad Request"); return; }
        auth = target[7 : target.len - 7];
        long slash = util::find(auth, "/");
        if (slash >= 0)
        {
            path = auth[(usz)slash : auth.len - (usz)slash];
            auth = auth[:(usz)slash];
        }
    }
    char[] host = auth;
    char[] port = is_connect ? (char[])"443" : (char[])"80";
    usz colon = auth.len;
    for (usz i = 0; i < auth.len; i++)
    {
        if (auth[i] == ':') colon = i;
        if (auth[i] == ']') colon = auth.len;
    }
    if (colon < auth.len)
    {
        host = auth[:colon];
        port = auth[colon + 1 : auth.len - colon - 1];
    }
    if (host.len > 2 && host[0] == '[' && host[host.len - 1] == ']') host = host[1 : host.len - 2];

    inspect::Verdict v;
    foreach (c : auth)
    {
        if (c <= ' ' || c >= 127 || c == '@' || c == '\\' || c == '%' || c == '?' || c == '#') inspect::block(&v, "authority mencurigakan", auth);
    }
    int up = -1;
    if (!v.blocked) up = connect_pinned(host, port, &v);
    ui::log_request(&v, method, target, false);
    guard::log_json(&v, method, target, false);
    if (v.blocked) { proxy::reply(client, "403 Forbidden by Alnilam"); return; }
    if (up < 0) { proxy::reply(client, "502 Bad Gateway"); return; }
    defer sys::close(up);

    usz body = (usz)end + 4;
    if (is_connect)
    {
        if (!proxy::send_all(client, "HTTP/1.1 200 Connection Established\r\n\r\n")) return;
    }
    else
    {
        char[17000] out @noinit;
        String head = (String)io::bprintf(&out, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n",
            (String)method, (String)path, (String)auth)!!;
        if (!proxy::send_all(up, (char[])head)) return;
        usz pos = line_end + 2;
        while (pos < (usz)end + 2)
        {
            usz e = pos + (usz)util::find(in[pos : have - pos], "\r\n");
            char[] h = in[pos : e + 2 - pos];
            pos = e + 2;
            if (util::istarts(h, "host:") || util::istarts(h, "connection:") || util::istarts(h, "proxy-")) continue;
            if (!proxy::send_all(up, h)) return;
        }
        if (!proxy::send_all(up, "\r\n")) return;
    }
    if (body < have && !proxy::send_all(up, in[body : have - body])) return;
    tunnel(client, up);
}
