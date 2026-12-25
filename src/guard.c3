// Rate limit, batas koneksi, log JSON, dan penurunan hak akses.
module alnilam::guard;
import std::io;
import alnilam::sys;
import alnilam::inspect;

extern fn int waitpid(int pid, int* status, int opts) @cname("waitpid");
extern fn char* inet_ntop(int af, void* src, char* dst, uint size) @cname("inet_ntop");
extern fn long time(long* t) @cname("time");
extern fn int open(char* path, int flags, ...) @cname("open");
extern fn long write(int fd, void* buf, usz len) @cname("write");
extern fn uint getuid() @cname("getuid");
extern fn int setgroups(usz n, void* list) @cname("setgroups");
extern fn int setgid(uint gid) @cname("setgid");
extern fn int setuid(uint uid) @cname("setuid");

uint g_rate = 120;        // request per menit per IP
uint g_max_conn = 64;
uint g_active;
int g_log_fd = -1;
char[64] g_ip;
usz g_ip_len;

struct Slot { char[16] ip; long window; uint count; }
Slot[1024] g_slots;

fn bool open_log(ZString path)
{
    g_log_fd = open((char*)path, 0x441, 0o640);     // WRONLY|CREAT|APPEND
    return g_log_fd >= 0;
}

fn void drop_privileges()
{
    if (getuid() != 0) return;
    if (setgroups(0, null) != 0 || setgid(65534) != 0 || setuid(65534) != 0)
    {
        io::eprintn("gagal menurunkan hak akses");
        sys::_exit(1);
    }
    io::printn("  hak akses diturunkan ke nobody");
}

// Dipanggil di proses induk. false = tolak koneksi ini.
fn bool admit(char[] sa)
{
    while (waitpid(-1, null, 1) > 0)
    {
        if (g_active > 0) g_active--;
    }
    int family = sa[0];
    char[16] key;
    if (family == sys::AF_INET)
    {
        key[:4] = sa[4:4];
    }
    else
    {
        key[..] = sa[8:16];
    }
    g_ip_len = 0;
    if (inet_ntop(family, &sa[family == sys::AF_INET ? 4 : 8], &g_ip[0], 64) != null)
    {
        while (g_ip_len < 63 && g_ip[g_ip_len] != 0) g_ip_len++;
    }
    if (g_active >= g_max_conn) return false;
    long window = time(null) / 60;
    usz free = 1024;
    for (usz i = 0; i < 1024; i++)
    {
        Slot* s = &g_slots[i];
        if (s.window != window) { if (free == 1024) free = i; continue; }
        if (s.ip[..] == key[..]) return ++s.count <= g_rate;
    }
    if (free == 1024) return false;                  // tabel penuh: fail-closed
    g_slots[free] = { key, window, 1 };
    return true;
}

fn void json_safe(char[] src, char[] dst, usz* len)
{
    *len = 0;
    foreach (c : src)
    {
        if (*len + 2 > dst.len) break;
        if (c == '"' || c == '\\') dst[(*len)++] = '\\';
        dst[(*len)++] = (c >= 32 && c < 127) ? c : '.';
    }
}

fn void log_json(inspect::Verdict* v, char[] method, char[] target, bool monitor)
{
    if (g_log_fd < 0) return;
    char[32] m; usz ml;
    char[600] t; usz tl;
    char[400] s; usz sl;
    json_safe(method, m[..], &ml);
    json_safe(target, t[..], &tl);
    json_safe(v.sample[:v.sample_len], s[..], &sl);
    String action = v.blocked ? (monitor ? "flag" : "block") : "allow";
    String reason = v.blocked ? v.reason.str_view() : "";
    char[2048] buf;
    String line = (String)io::bprintf(&buf, `{"ts":%d,"ip":"%s","action":"%s","method":"%s","target":"%s","reason":"%s","sample":"%s"}` "\n",
        time(null), (String)g_ip[:g_ip_len], action, (String)m[:ml], (String)t[:tl], reason, (String)s[:sl])!!;
    write(g_log_fd, line.ptr, line.len);
}
