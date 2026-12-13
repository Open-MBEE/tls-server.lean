// The POSIX side of the shim: system and OpenSSL headers, BSD sockets, pthread, errno.
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

typedef int sock_t;
#define NO_SOCK (-1)
static void sock_close(sock_t s) { close(s); }

static int sys_err(void) { return errno; }
static void sys_err_set(int e) { errno = e; }
static void sys_err_text(int e, char *buf, size_t size) { snprintf(buf, size, "%s", strerror(e)); }

typedef pthread_mutex_t mutex_t;
static void mutex_init(mutex_t *m) { pthread_mutex_init(m, NULL); }
static void mutex_lock(mutex_t *m) { pthread_mutex_lock(m); }
static void mutex_unlock(mutex_t *m) { pthread_mutex_unlock(m); }
static void mutex_destroy(mutex_t *m) { pthread_mutex_destroy(m); }

static pthread_once_t g_tls_once = PTHREAD_ONCE_INIT;
static void run_once(void (*f)(void)) { pthread_once(&g_tls_once, f); }

// SIGPIPE ignored: a peer gone before a write then makes SSL_write fail (reported by `write`)
// instead of ending the process.
static void platform_init(void) { signal(SIGPIPE, SIG_IGN); }

static long now_seconds(void) { return (long)time(NULL); }

// A listening socket may rebind its port at once; it needs no wake socket, shutdown wakes its accepts.
static bool listener_arm(sock_t fd, sock_t *wake) {
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  *wake = NO_SOCK;
  return true;
}
static void listener_disarm(sock_t wake) { (void)wake; }
static sock_t await_connection(sock_t fd, sock_t wake) { (void)wake; return accept(fd, NULL, NULL); }
static void wake_accepts(sock_t fd, sock_t wake) { (void)wake; shutdown(fd, SHUT_RDWR); }
static void wake_handshake(sock_t fd) { shutdown(fd, SHUT_RDWR); }
// A peer that ends without closing shows as end of file (SSL_ERROR_SYSCALL with 0), not as an error.
static bool peer_gone(int e) { (void)e; return false; }

// A PEM file created with `mode` and truncated; fclose's verdict is counted by the writers, since a
// buffered write can fail only then.
static FILE *pem_open(const char *path, mode_t mode) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
  if (fd < 0) return NULL;
  if (fchmod(fd, mode) != 0) { close(fd); return NULL; }
  FILE *f = fdopen(fd, "w");
  if (!f) close(fd);
  return f;
}
// The key is written mode 0600, the certificate 0644.
static bool write_key(const char *path, EVP_PKEY *key) {
  FILE *f = pem_open(path, 0600);
  if (!f) return false;
  bool ok = PEM_write_PrivateKey(f, key, NULL, NULL, 0, NULL, NULL) != 0;
  if (fclose(f) != 0) ok = false;
  return ok;
}
static bool write_cert(const char *path, X509 *crt) {
  FILE *f = pem_open(path, 0644);
  if (!f) return false;
  bool ok = PEM_write_X509(f, crt) != 0;
  if (fclose(f) != 0) ok = false;
  return ok;
}
