// Tampilan terminal: pink pastel + putih.
module alnilam::ui;
import std::io;
import alnilam::sys;
import alnilam::inspect;

bool g_color = true;

fn String pink()  => g_color ? "\e[38;2;255;182;213m" : "";
fn String white() => g_color ? "\e[97m" : "";
fn String bold()  => g_color ? "\e[1m" : "";
fn String dim()   => g_color ? "\e[2m" : "";
fn String reset() => g_color ? "\e[0m" : "";

fn void init()
{
    if (sys::getenv("NO_COLOR") != null) g_color = false;
}

fn void banner()
{
    String p = pink();
    String w = white();
    io::printn();
    io::printfn("%s%s     █████╗ ██╗     ███╗   ██╗██╗██╗      █████╗ ███╗   ███╗", bold(), p);
    io::printfn("%s    ██╔══██╗██║     ████╗  ██║██║██║     ██╔══██╗████╗ ████║", p);
    io::printfn("%s    ███████║██║     ██╔██╗ ██║██║██║     ███████║██╔████╔██║", w);
    io::printfn("%s    ██╔══██║██║     ██║╚██╗██║██║██║     ██╔══██║██║╚██╔╝██║", w);
    io::printfn("%s    ██║  ██║███████╗██║ ╚████║██║███████╗██║  ██║██║ ╚═╝ ██║", p);
    io::printfn("%s    ╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚═╝╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝%s", p, reset());
    io::printfn("%s      ✦      %s✦      %s✦   %sSSRF Reverse Proxy WAF · v1.2%s\n", p, w, p, w, reset());
}

fn void usage()
{
    banner();
    io::printfn("%sPemakaian%s", pink(), reset());
    io::printn("  alnilam --upstream URL [--preserve-host] [--listen HOST:PORT] [--allow HOST]... [--monitor]");
    io::printn("  alnilam --egress [--listen HOST:PORT]        (Egress Guard)");
    io::printn("  opsi: --rate N/menit  --max-conn N  --log-json FILE");
    io::printn("  alnilam --check URL [--allow HOST]...\n");
    io::printfn("%sOpsi%s", pink(), reset());
    io::printn("  --upstream   aplikasi yang dilindungi: host:port, http://..., https://...");
    io::printn("  --listen     alamat WAF (default 127.0.0.1:8080)");
    io::printn("  --allow      host yang selalu diizinkan (boleh berulang)");
    io::printn("  --monitor    hanya catat, jangan blokir");
    io::printn("  --check      uji satu URL tanpa menjalankan server");
}

fn void ready(ZString lh, ZString lp, ZString uh, ZString up, bool monitor)
{
    banner();
    io::printfn("  %s● listen  %s %s:%s", pink(), white(), lh, lp);
    io::printfn("  %s● upstream%s %s:%s", pink(), white(), uh, up);
    io::printfn("  %s● mode    %s %s%s\n", pink(), white(), monitor ? "MONITOR (tidak memblokir)" : "BLOCK", reset());
    sys::fflush(null);
}

fn void log_request(inspect::Verdict* v, char[] method, char[] path, bool monitor)
{
    // bersihkan byte kontrol sebelum dicetak
    char[128] p;
    usz n = path.len < p.len ? path.len : p.len;
    for (usz i = 0; i < n; i++) p[i] = (path[i] >= 32 && path[i] < 127) ? path[i] : '.';
    char[16] m;
    usz mn = method.len < m.len ? method.len : m.len;
    for (usz i = 0; i < mn; i++) m[i] = (method[i] >= 'A' && method[i] <= 'Z') ? method[i] : '?';

    if (!v.blocked)
    {
        io::printfn("%s  ✓ ALLOW %s %s %s%s", white(), (String)m[:mn], (String)p[:n], dim(), reset());
    }
    else
    {
        io::printfn("%s%s  ✦ %s %s%s %s\n      %s↳ %s: %s%s", bold(), pink(), monitor ? "FLAG " : "BLOCK", white(),
            (String)m[:mn], (String)p[:n], pink(), v.reason, (String)v.sample[:v.sample_len], reset());
    }
    sys::fflush(null);
}
