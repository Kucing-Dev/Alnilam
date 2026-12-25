// Klasifikasi alamat IP hasil resolusi.
module alnilam::ipcheck;

fn bool blocked_v4(char[] ip)
{
    char a = ip[0];
    char b = ip[1];
    char c = ip[2];
    if (a == 0 || a == 10 || a == 127 || a >= 224) return true;
    if (a == 100 && b >= 64 && b <= 127) return true;                  // CGNAT
    if (a == 169 && b == 254) return true;                             // link-local / metadata
    if (a == 172 && b >= 16 && b <= 31) return true;
    if (a == 192 && b == 168) return true;
    if (a == 192 && b == 0 && (c == 0 || c == 2)) return true;
    if (a == 192 && b == 88 && c == 99) return true;
    if (a == 198 && (b == 18 || b == 19)) return true;
    if (a == 198 && b == 51 && c == 100) return true;
    if (a == 203 && b == 0 && c == 113) return true;
    if (a == 168 && b == 63 && c == 129 && ip[3] == 16) return true;   // Azure wireserver
    return false;
}

// IPv6: default-deny, hanya global unicast 2000::/3 tanpa rentang transisi.
fn bool blocked_v6(char[] ip)
{
    if ((ip[0] & 0xE0) != 0x20) return true;                           // ::1, fc00, fe80, ::ffff:, 64:ff9b
    if (ip[0] == 0x20 && ip[1] == 0x02) return true;                   // 6to4
    if (ip[0] == 0x20 && ip[1] == 0x01 && ip[2] < 0x02) return true;   // 2001::/23 (Teredo dll)
    if (ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8) return true;
    return false;
}
