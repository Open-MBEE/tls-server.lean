// The Windows side of the shim: Winsock, kernel32 and the C runtime declared by hand, since the C
// compiler in Lean's Windows toolchain has no system headers; the libraries are in the toolchain.
#include <stddef.h>
#include <stdint.h>

void *malloc(size_t size);
void free(void *p);
void *memset(void *p, int c, size_t n);
int snprintf(char *buf, size_t size, const char *format, ...);
typedef long long time_t;
time_t _time64(time_t *t);

#include "leantls_openssl.h"

typedef uintptr_t sock_t;
#define NO_SOCK (~(sock_t)0)
typedef int socklen_t;
struct sockaddr;
struct in_addr { uint32_t s_addr; };
struct sockaddr_in { short sin_family; unsigned short sin_port; struct in_addr sin_addr; char sin_zero[8]; };
typedef struct { unsigned int fd_count; sock_t fd_array[64]; } fd_set;
struct timeval;
enum { AF_INET = 2, SOCK_STREAM = 1, SOCK_DGRAM = 2, SD_BOTH = 2, WSAEINTR = 10004, WSAEWOULDBLOCK = 10035,
       WSAECONNABORTED = 10053, WSAECONNRESET = 10054 };
#define FIONBIO ((long)0x8004667E)

int WSAStartup(unsigned short version, void *data);
int WSAGetLastError(void);
void WSASetLastError(int e);
sock_t socket(int af, int type, int protocol);
int bind(sock_t s, const struct sockaddr *addr, int len);
int listen(sock_t s, int backlog);
sock_t accept(sock_t s, struct sockaddr *addr, int *len);
int connect(sock_t s, const struct sockaddr *addr, int len);
int getsockname(sock_t s, struct sockaddr *addr, int *len);
int send(sock_t s, const char *buf, int len, int flags);
int select(int n, fd_set *r, fd_set *w, fd_set *e, const struct timeval *timeout);
int ioctlsocket(sock_t s, long cmd, unsigned long *arg);
int shutdown(sock_t s, int how);
int closesocket(sock_t s);
int inet_pton(int af, const char *src, void *dst);
unsigned short htons(unsigned short v);
unsigned short ntohs(unsigned short v);

void AcquireSRWLockExclusive(void **lock);
void ReleaseSRWLockExclusive(void **lock);
int InitOnceExecuteOnce(void **once, int (*f)(void **, void *, void **), void *param, void **context);
int SetHandleInformation(void *handle, uint32_t mask, uint32_t flags);
uint32_t FormatMessageA(uint32_t flags, const void *source, uint32_t id, uint32_t language, char *buf,
                        uint32_t size, void *args);

static void sock_close(sock_t s) { closesocket(s); }
// A socket is inherited by the processes its owner starts unless HANDLE_FLAG_INHERIT (1) is cleared:
// a child would keep a closed listener's port bound.
static void sock_private(sock_t s) { SetHandleInformation((void *)s, 1, 0); }

// Winsock reports through WSAGetLastError, not errno; the text is the system's, its line end dropped.
static int sys_err(void) { return WSAGetLastError(); }
static void sys_err_set(int e) { WSASetLastError(e); }
static void sys_err_text(int e, char *buf, size_t size) {
  // FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS
  uint32_t n = FormatMessageA(0x1000 | 0x200, NULL, (uint32_t)e, 0, buf, (uint32_t)size, NULL);
  while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ' || buf[n - 1] == '.')) n--;
  if (n == 0) snprintf(buf, size, "Windows error %d", e);
  else buf[n] = 0;
}

// A slim reader/writer lock, held exclusively: one word, all zero when free, nothing to destroy.
typedef void *mutex_t;
static void mutex_init(mutex_t *m) { *m = NULL; }
static void mutex_lock(mutex_t *m) { AcquireSRWLockExclusive(m); }
static void mutex_unlock(mutex_t *m) { ReleaseSRWLockExclusive(m); }
static void mutex_destroy(mutex_t *m) { (void)m; }

static void *g_tls_once = NULL;
static int run_once_entry(void **once, void *f, void **context) {
  (void)once; (void)context;
  ((void (*)(void))f)();
  return 1;
}
static void run_once(void (*f)(void)) { InitOnceExecuteOnce(&g_tls_once, run_once_entry, (void *)f, NULL); }

// Winsock 2.2 started; Windows has no SIGPIPE, a write to a peer that has gone fails with a message.
static void platform_init(void) {
  union { void *align; char bytes[1024]; } data;
  WSAStartup(0x0202, &data);
}

static long now_seconds(void) { return (long)_time64(NULL); }

// Windows wakes no accept by shutdown: the listener does not block, and its accepts wait in `select`
// on it and on `wake`, a datagram socket connected to itself that one datagram makes readable for good.
static bool listener_arm(sock_t fd, sock_t *wake) {
  unsigned long on = 1;
  struct sockaddr_in addr;
  int len = sizeof addr;
  *wake = NO_SOCK;
  if (ioctlsocket(fd, FIONBIO, &on) != 0) return false;
  sock_t w = socket(AF_INET, SOCK_DGRAM, 0);
  if (w == NO_SOCK) return false;
  memset(&addr, 0, sizeof addr);
  addr.sin_family = AF_INET;
  if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1 || bind(w, (struct sockaddr *)&addr, sizeof addr) != 0 ||
      getsockname(w, (struct sockaddr *)&addr, &len) != 0 || connect(w, (struct sockaddr *)&addr, sizeof addr) != 0) {
    int e = WSAGetLastError();
    closesocket(w);
    WSASetLastError(e);
    return false;
  }
  sock_private(fd);
  sock_private(w);
  *wake = w;
  return true;
}
static void listener_disarm(sock_t wake) { if (wake != NO_SOCK) closesocket(wake); }
// The next connection, made blocking again (it inherits the listener's mode); NO_SOCK once woken.
static sock_t await_connection(sock_t fd, sock_t wake) {
  for (;;) {
    fd_set r;
    r.fd_count = 2; r.fd_array[0] = fd; r.fd_array[1] = wake;
    if (select(0, &r, NULL, NULL, NULL) < 0) return NO_SOCK;
    for (unsigned int i = 0; i < r.fd_count; i++)
      if (r.fd_array[i] == wake) { WSASetLastError(WSAEINTR); return NO_SOCK; }
    sock_t c = accept(fd, NULL, NULL);
    if (c != NO_SOCK) { unsigned long off = 0; ioctlsocket(c, FIONBIO, &off); sock_private(c); return c; }
    if (WSAGetLastError() != WSAEWOULDBLOCK) return NO_SOCK;
  }
}
static void wake_accepts(sock_t fd, sock_t wake) { (void)fd; send(wake, "", 1, 0); }
static void wake_handshake(sock_t fd) { shutdown(fd, SD_BOTH); }
// Windows resets the connections of a process that ends without closing them: the peer is gone.
static bool peer_gone(int e) { return e == WSAECONNRESET || e == WSAECONNABORTED; }

// A PEM file written whole through OpenSSL's BIO, which takes the path as UTF-8. There are no POSIX
// modes on Windows: the files get the access list their directory gives them.
static BIO *pem_open(const char *path) { return BIO_new_file(path, "wb"); }
static bool pem_close(BIO *b, bool ok) {
  if (BIO_flush(b) != 1) ok = false;
  BIO_free(b);
  return ok;
}
static bool write_key(const char *path, EVP_PKEY *key) {
  BIO *b = pem_open(path);
  return b && pem_close(b, PEM_write_bio_PrivateKey(b, key, NULL, NULL, 0, NULL, NULL) != 0);
}
static bool write_cert(const char *path, X509 *crt) {
  BIO *b = pem_open(path);
  return b && pem_close(b, PEM_write_bio_X509(b, crt) != 0);
}
