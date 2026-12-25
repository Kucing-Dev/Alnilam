module alnilam;
import std::io;
import alnilam::proxy;
import alnilam::inspect;
import alnilam::ui;
import alnilam::guard;
import alnilam::util;

// Pecah "host:port" / "[v6]:port" di tempat menjadi dua ZString.
fn bool split_hostport(String s, char[] buf, ZString* host, ZString* port)
{
    if (s.len == 0 || s.len >= buf.len) return false;
    buf[:s.len] = s[..];
    buf[s.len] = 0;
    usz i = s.len;
    while (i > 0 && buf[i - 1] != ':') i--;
    if (i < 2 || i == s.len) return false;
    buf[i - 1] = 0;
    usz start = 0;
    if (buf[0] == '[' && buf[i - 2] == ']')
    {
        buf[i - 2] = 0;
        start = 1;
    }
    *host = (ZString)&buf[start];
    *port = (ZString)&buf[i];
    return true;
}

// Terima "host:port", "http://host[:port]" atau "https://host[:port]".
fn bool parse_upstream(String s, char[] buf, proxy::Config* cfg)
{
    String def = "";
    if (util::istarts((char[])s, "https://")) { s = s[8 : s.len - 8]; cfg.up_tls = true; def = ":443"; }
    if (util::istarts((char[])s, "http://")) { s = s[7 : s.len - 7]; def = ":80"; }
    if (s.len > 0 && s[s.len - 1] == '/') s = s[:s.len - 1];
    if (s.len == 0 || s.len > 255) return false;
    foreach (c : s)
    {
        if (c <= ' ' || c >= 127 || c == '/' || c == '@' || c == '?' || c == '#') return false;
    }
    cfg.authority = s;
    if (split_hostport(s, buf, &cfg.up_host, &cfg.up_port)) return true;
    if (def.len == 0) return false;
    char[280] tmp;
    usz n = s.len + def.len;
    tmp[:s.len] = s[..];
    tmp[s.len : def.len] = def[..];
    return split_hostport((String)tmp[:n], buf, &cfg.up_host, &cfg.up_port);
}

fn int main(String[] args)
{
    ui::init();
    proxy::Config cfg = { .listen_host = "127.0.0.1", .listen_port = "8080" };
    char[300] lbuf;
    char[300] ubuf;
    String check;
    bool has_up = false;

    for (usz i = 1; i < args.len; i++)
    {
        String a = args[i];
        if (a == "--preserve-host") { cfg.preserve_host = true; continue; }
        if (a == "--egress") { cfg.egress = true; continue; }
        if (a == "--monitor") { cfg.monitor = true; continue; }
        if (a == "--help" || a == "-h" || i + 1 >= args.len) { ui::usage(); return a == "--help" || a == "-h" ? 0 : 2; }
        String val = args[++i];
        switch (a)
        {
            case "--listen":
                if (!split_hostport(val, lbuf[..], &cfg.listen_host, &cfg.listen_port)) { ui::usage(); return 2; }
            case "--upstream":
                if (!parse_upstream(val, ubuf[..], &cfg)) { ui::usage(); return 2; }
                has_up = true;
            case "--allow":
                if (!inspect::allow_host((char[])val)) { io::eprintn("--allow tidak valid / terlalu banyak"); return 2; }
            case "--rate":
                guard::g_rate = val.to_uint() ?? 0;
                if (guard::g_rate == 0) { ui::usage(); return 2; }
            case "--max-conn":
                guard::g_max_conn = val.to_uint() ?? 0;
                if (guard::g_max_conn == 0) { ui::usage(); return 2; }
            case "--log-json":
                if (!guard::open_log(val.zstr_tcopy())) { io::eprintn("tidak bisa membuka file log"); return 2; }
            case "--check":
                check = val;
            default:
                ui::usage();
                return 2;
        }
    }

    if (check.len > 0)
    {
        inspect::Verdict v;
        inspect::check_value(&v, "url", (char[])check);
        if (v.blocked)
        {
            io::printfn("%s✦ BLOCK%s %s", ui::pink(), ui::reset(), v.reason);
            return 1;
        }
        io::printfn("%s✓ ALLOW%s", ui::white(), ui::reset());
        return 0;
    }
    if (cfg.egress)
    {
        cfg.up_host = "(egress)";
        cfg.up_port = "dinamis";
    }
    if (!has_up && !cfg.egress) { ui::usage(); return 2; }
    return proxy::serve(&cfg);
}
