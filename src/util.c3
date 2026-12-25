module alnilam::util;

fn char lower(char c) => (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;

fn bool ieq(char[] a, char[] b)
{
    if (a.len != b.len) return false;
    for (usz i = 0; i < a.len; i++)
    {
        if (lower(a[i]) != lower(b[i])) return false;
    }
    return true;
}

fn bool istarts(char[] s, char[] p) => s.len >= p.len && ieq(s[:p.len], p);
fn bool iends(char[] s, char[] p) => s.len >= p.len && ieq(s[s.len - p.len : p.len], p);

// Indeks kemunculan pertama, atau -1.
fn long find(char[] s, char[] n)
{
    if (n.len > s.len) return -1;
    for (usz i = 0; i <= s.len - n.len; i++)
    {
        if (ieq(s[i : n.len], n)) return (long)i;
    }
    return -1;
}

fn char[] trim(char[] s)
{
    usz a = 0;
    usz b = s.len;
    while (a < b && s[a] <= ' ') a++;
    while (b > a && s[b - 1] <= ' ') b--;
    return s[a : b - a];
}

fn int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    char l = lower(c);
    if (l >= 'a' && l <= 'f') return l - 'a' + 10;
    return -1;
}

// Decode %XX ke dst. plus = ubah '+' menjadi spasi. Hasil tidak pernah lebih panjang.
fn usz pct_decode(char[] src, char[] dst, bool plus)
{
    usz o = 0;
    for (usz i = 0; i < src.len && o < dst.len; i++)
    {
        char c = src[i];
        if (c == '%' && i + 2 < src.len && hexval(src[i + 1]) >= 0 && hexval(src[i + 2]) >= 0)
        {
            c = (char)(hexval(src[i + 1]) * 16 + hexval(src[i + 2]));
            i += 2;
        }
        else if (c == '+' && plus)
        {
            c = ' ';
        }
        dst[o++] = c;
    }
    return o;
}
