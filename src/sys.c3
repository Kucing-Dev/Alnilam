// Binding POSIX/libc minimal (Linux x86_64 / aarch64).
module alnilam::sys;

struct AddrInfo
{
    int flags;
    int family;
    int socktype;
    int protocol;
    uint addrlen;
    char* addr;      // sockaddr*
    char* canonname;
    AddrInfo* next;
}

struct TimeVal { long sec; long usec; }

const int AF_UNSPEC = 0;
const int AF_INET = 2;
const int AF_INET6 = 10;
const int SOCK_STREAM = 1;
const int SOL_SOCKET = 1;
const int SO_REUSEADDR = 2;
const int SO_RCVTIMEO = 20;
const int SO_SNDTIMEO = 21;
const int AI_PASSIVE = 1;
const int MSG_NOSIGNAL = 0x4000;
const int SIGCHLD = 17;

extern fn int socket(int domain, int type, int protocol) @cname("socket");
extern fn int setsockopt(int fd, int level, int name, void* val, uint len) @cname("setsockopt");
extern fn int bind(int fd, void* addr, uint len) @cname("bind");
extern fn int listen(int fd, int backlog) @cname("listen");
extern fn int accept(int fd, void* addr, uint* len) @cname("accept");
extern fn int connect(int fd, void* addr, uint len) @cname("connect");
extern fn long recv(int fd, void* buf, usz len, int flags) @cname("recv");
extern fn long send(int fd, void* buf, usz len, int flags) @cname("send");
extern fn int close(int fd) @cname("close");
extern fn int getaddrinfo(char* node, char* service, AddrInfo* hints, AddrInfo** res) @cname("getaddrinfo");
extern fn void freeaddrinfo(AddrInfo* res) @cname("freeaddrinfo");
extern fn int fork() @cname("fork");
extern fn void* signal(int sig, void* handler) @cname("signal");
extern fn uint alarm(uint sec) @cname("alarm");
extern fn void _exit(int code) @cname("_exit");
extern fn char* getenv(char* name) @cname("getenv");
extern fn int fflush(void* stream) @cname("fflush");
