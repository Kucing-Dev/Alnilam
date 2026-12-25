// TLS ke upstream lewat OpenSSL, sertifikat dan hostname selalu diverifikasi.
module alnilam::tls;

extern fn void* client_method() @cname("TLS_client_method");
extern fn void* ctx_new(void* m) @cname("SSL_CTX_new");
extern fn int ctx_paths(void* ctx) @cname("SSL_CTX_set_default_verify_paths");
extern fn void ctx_verify(void* ctx, int mode, void* cb) @cname("SSL_CTX_set_verify");
extern fn void* ssl_new(void* ctx) @cname("SSL_new");
extern fn int set_fd(void* ssl, int fd) @cname("SSL_set_fd");
extern fn int set_host(void* ssl, char* host) @cname("SSL_set1_host");
extern fn long ssl_ctrl(void* ssl, int cmd, long larg, void* parg) @cname("SSL_ctrl");
extern fn int ssl_connect(void* ssl) @cname("SSL_connect");
extern fn int read(void* ssl, void* buf, int len) @cname("SSL_read");
extern fn int write(void* ssl, void* buf, int len) @cname("SSL_write");

fn void* open(int fd, ZString host)
{
    void* ctx = ctx_new(client_method());
    if (ctx == null || ctx_paths(ctx) != 1) return null;
    ctx_verify(ctx, 1, null);                       // SSL_VERIFY_PEER
    void* ssl = ssl_new(ctx);
    if (ssl == null || set_fd(ssl, fd) != 1 || set_host(ssl, (char*)host) != 1) return null;
    ssl_ctrl(ssl, 55, 0, (char*)host);              // SNI
    if (ssl_connect(ssl) != 1) return null;
    return ssl;
}
