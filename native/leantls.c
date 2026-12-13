// A TLS server for Lean over OpenSSL: a listening socket, a server context from a certificate and
// its key, accepted connections read and written, and a self-signed certificate made on the spot.
// Every function answers an `EIO String` value: the error is a message.
#include <lean/lean.h>
// The platform: sockets, a mutex, a once, the system's error, and the two PEM writers.
#ifdef _WIN32
#include "leantls_windows.h"
#else
#include "leantls_posix.h"
#endif

static lean_external_class *g_tls_ctx_class = NULL;
static lean_external_class *g_tls_conn_class = NULL;

typedef struct {
  SSL *ssl;
  sock_t fd;
  bool eof;
} Conn;

// A connection accepted and in its handshake, on the stack of its accept.
typedef struct Pending {
  sock_t fd;
  struct Pending *next;
} Pending;

// `mu` guards fd, accepting, closed and pending; the descriptor is closed only when no accept is using it.
// `wake` is the socket that wakes the accepts on Windows, and none elsewhere.
typedef struct {
  mutex_t mu;
  Pending *pending;
  sock_t fd;
  sock_t wake;
  int accepting;
  bool closed;
  uint16_t port;
} Lst;

static lean_external_class *g_tls_lst_class = NULL;

// The error: `what`, then OpenSSL's pending error or the system's when either says more. The shim is
// C and uses no C++ standard library, as Lean's linker does not link it.
static lean_object *fail_with(const char *what, const char *subject) {
  char msg[512];
  int n = subject ? snprintf(msg, sizeof msg, "%s %s", what, subject) : snprintf(msg, sizeof msg, "%s", what);
  if (n < 0) n = 0;
  if ((size_t)n > sizeof msg - 1) n = sizeof msg - 1;
  unsigned long e = ERR_get_error();
  if (e != 0) {
    char buf[256];
    ERR_error_string_n(e, buf, sizeof buf);
    snprintf(msg + n, sizeof msg - n, ": %s", buf);
  } else if (sys_err() != 0) {
    char buf[256];
    sys_err_text(sys_err(), buf, sizeof buf);
    snprintf(msg + n, sizeof msg - n, ": %s", buf);
  }
  ERR_clear_error();
  return lean_io_result_mk_error(lean_mk_string(msg));
}
static lean_object *fail(const char *what) { return fail_with(what, NULL); }

static void ctx_finalizer(void *p) { SSL_CTX_free((SSL_CTX *)p); }
static void conn_finalizer(void *p) {
  Conn *c = (Conn *)p;
  if (c->ssl) SSL_free(c->ssl);
  if (c->fd != NO_SOCK) sock_close(c->fd);
  free(c);
}
// The sockets of a closed listener that no accept is using any more; `mu` is held, or `l` is unreachable.
static void lst_release(Lst *l) {
  if (l->fd != NO_SOCK) { sock_close(l->fd); l->fd = NO_SOCK; }
  listener_disarm(l->wake);
  l->wake = NO_SOCK;
}
static void lst_finalizer(void *p) {
  Lst *l = (Lst *)p;
  lst_release(l);
  mutex_destroy(&l->mu);
  free(l);
}
static void noop_foreach(void *p, b_lean_obj_arg f) { (void)p; (void)f; }

// Once, whichever task comes first: OpenSSL, the three external classes, and the platform's own
// start (SIGPIPE ignored on POSIX, Winsock started on Windows).
static void initialize_once(void) {
  SSL_library_init();
  SSL_load_error_strings();
  g_tls_ctx_class = lean_register_external_class(ctx_finalizer, noop_foreach);
  g_tls_conn_class = lean_register_external_class(conn_finalizer, noop_foreach);
  g_tls_lst_class = lean_register_external_class(lst_finalizer, noop_foreach);
  platform_init();
}
static void initialize(void) { run_once(initialize_once); }


// lean_tls_self_signed cn san days certPath keyPath: an RSA-2048 key and a self-signed X.509 v3
// certificate for `cn` with the subjectAltName `san` (e.g. "IP:127.0.0.1,DNS:localhost"), valid
// `days` days from now, written as PEM to the two paths. RFC 5280: version (§4.1.2.1), serial
// (§4.1.2.2), issuer = subject (§4.1.2.4, §4.1.2.6), validity (§4.1.2.5), subjectAltName (§4.2.1.6),
// basicConstraints (§4.2.1.9), subjectKeyIdentifier (§4.2.1.2); PEM per RFC 7468.
LEAN_EXPORT lean_object *lean_tls_self_signed(b_lean_obj_arg cn, b_lean_obj_arg san, uint32_t days,
                                              b_lean_obj_arg certPath, b_lean_obj_arg keyPath,
                                              lean_obj_arg w) {
  initialize();
  sys_err_set(0);
  EVP_PKEY *key = EVP_RSA_gen(2048);
  if (!key) return fail("key generation failed");
  X509 *crt = X509_new();
  if (!crt) { EVP_PKEY_free(key); return fail("certificate allocation failed"); }
  X509_set_version(crt, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(crt), now_seconds());
  X509_gmtime_adj(X509_getm_notBefore(crt), 0);
  // Days, not seconds: `long` is 32 bits on Windows, and a century of seconds does not fit in it.
  if (!X509_time_adj_ex(X509_getm_notAfter(crt), days > 0x7fffffff ? 0x7fffffff : (int)days, 0, NULL)) {
    X509_free(crt); EVP_PKEY_free(key); return fail("validity out of range");
  }
  X509_set_pubkey(crt, key);
  X509_NAME *name = X509_get_subject_name(crt);
  if (X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)lean_string_cstr(cn), -1, -1, 0) != 1) {
    X509_free(crt); EVP_PKEY_free(key); return fail_with("common name rejected:", lean_string_cstr(cn));
  }
  X509_set_issuer_name(crt, name);
  X509V3_CTX v3;
  X509V3_set_ctx_nodb(&v3);
  X509V3_set_ctx(&v3, crt, crt, NULL, NULL, 0);
  const char *exts[][2] = {{"subjectAltName", lean_string_cstr(san)}, {"basicConstraints", "critical,CA:TRUE"},
                           {"subjectKeyIdentifier", "hash"}};
  for (size_t i = 0; i < sizeof exts / sizeof exts[0]; i++) {
    const char **e = exts[i];
    X509_EXTENSION *x = X509V3_EXT_conf(NULL, &v3, e[0], e[1]);
    if (!x) { X509_free(crt); EVP_PKEY_free(key); return fail_with("extension failed:", e[0]); }
    X509_add_ext(crt, x, -1);
    X509_EXTENSION_free(x);
  }
  if (X509_sign(crt, key, EVP_sha256()) == 0) { X509_free(crt); EVP_PKEY_free(key); return fail("signing failed"); }
  if (!write_key(lean_string_cstr(keyPath), key)) {
    X509_free(crt); EVP_PKEY_free(key); return fail_with("writing failed:", lean_string_cstr(keyPath));
  }
  if (!write_cert(lean_string_cstr(certPath), crt)) {
    X509_free(crt); EVP_PKEY_free(key); return fail_with("writing failed:", lean_string_cstr(certPath));
  }
  X509_free(crt);
  EVP_PKEY_free(key);
  return lean_io_result_mk_ok(lean_box(0));
}

// A listen that failed: the sockets closed, the system's error kept for the message.
static lean_object *listen_failed(sock_t fd, sock_t wake, const char *what) {
  int e = sys_err();
  sock_close(fd);
  listener_disarm(wake);
  sys_err_set(e);
  return fail(what);
}

// lean_tls_listen host port: a TCP socket bound to `host:port` (port 0 for any free one), listening —
// a Listener, closed when it is dropped or by lean_tls_listener_close.
LEAN_EXPORT lean_object *lean_tls_listen(b_lean_obj_arg host, uint16_t port, lean_obj_arg w) {
  initialize();
  sys_err_set(0);
  sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd == NO_SOCK) return fail("socket failed");
  sock_t wake;
  if (!listener_arm(fd, &wake)) return listen_failed(fd, wake, "socket failed");
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof addr);
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (inet_pton(AF_INET, lean_string_cstr(host), &addr.sin_addr) != 1) return listen_failed(fd, wake, "not an IPv4 address");
  if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0) return listen_failed(fd, wake, "bind failed");
  if (listen(fd, 16) != 0) return listen_failed(fd, wake, "listen failed");
  socklen_t len = sizeof addr;
  if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0) return listen_failed(fd, wake, "getsockname failed");
  Lst *l = (Lst *)malloc(sizeof *l);
  mutex_init(&l->mu);
  l->fd = fd;
  l->wake = wake;
  l->accepting = 0;
  l->pending = NULL;
  l->closed = false;
  l->port = ntohs(addr.sin_port);
  return lean_io_result_mk_ok(lean_alloc_external(g_tls_lst_class, l));
}

// lean_tls_listener_port l: the port the listener is bound to.
LEAN_EXPORT uint16_t lean_tls_listener_port(b_lean_obj_arg lst) {
  return ((Lst *)lean_get_external_data(lst))->port;
}

// lean_tls_listener_close l: the listening socket closed; a later accept fails, and one in progress is
// woken by shutdown, whether it waits for a connection or for its handshake.
LEAN_EXPORT lean_object *lean_tls_listener_close(b_lean_obj_arg lst, lean_obj_arg w) {
  Lst *l = (Lst *)lean_get_external_data(lst);
  mutex_lock(&l->mu);
  if (!l->closed) {
    l->closed = true;
    if (l->accepting > 0) wake_accepts(l->fd, l->wake);
    else lst_release(l);
    for (Pending *p = l->pending; p; p = p->next) wake_handshake(p->fd);
  }
  mutex_unlock(&l->mu);
  return lean_io_result_mk_ok(lean_box(0));
}

// lean_tls_server_context certPath keyPath: a TLS server context presenting that certificate.
LEAN_EXPORT lean_object *lean_tls_server_context(b_lean_obj_arg certPath, b_lean_obj_arg keyPath,
                                                 lean_obj_arg w) {
  initialize();
  sys_err_set(0);
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  if (!ctx) return fail("SSL_CTX_new failed");
  // TLS 1.2 (RFC 5246) or 1.3 (RFC 8446) and nothing below; no CertificateRequest (RFC 8446 §4.3.2 /
  // RFC 5246 §7.4.4), so clients are not authenticated.
  if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) { SSL_CTX_free(ctx); return fail("TLS 1.2 minimum refused"); }
  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
  if (SSL_CTX_use_certificate_chain_file(ctx, lean_string_cstr(certPath)) != 1) { SSL_CTX_free(ctx); return fail("certificate rejected"); }
  if (SSL_CTX_use_PrivateKey_file(ctx, lean_string_cstr(keyPath), SSL_FILETYPE_PEM) != 1) { SSL_CTX_free(ctx); return fail("key rejected"); }
  if (SSL_CTX_check_private_key(ctx) != 1) { SSL_CTX_free(ctx); return fail("key does not match the certificate"); }
  return lean_io_result_mk_ok(lean_alloc_external(g_tls_ctx_class, ctx));
}

// lean_tls_accept ctx l: the next connection on the listener, its TLS handshake (RFC 8446 §4 /
// RFC 5246 §7.4) done by SSL_accept.
LEAN_EXPORT lean_object *lean_tls_accept(b_lean_obj_arg ctx, b_lean_obj_arg lst, lean_obj_arg w) {
  sys_err_set(0);
  Lst *l = (Lst *)lean_get_external_data(lst);
  mutex_lock(&l->mu);
  if (l->closed) { mutex_unlock(&l->mu); return fail("listener closed"); }
  sock_t fd = l->fd;
  sock_t wake = l->wake;
  l->accepting++;
  mutex_unlock(&l->mu);
  sock_t c = await_connection(fd, wake);
  int e = sys_err();
  mutex_lock(&l->mu);
  bool closed = l->closed;
  if (--l->accepting == 0 && closed) lst_release(l);
  Pending self = {c, l->pending};
  if (c != NO_SOCK && !closed) l->pending = &self;
  mutex_unlock(&l->mu);
  if (closed) { if (c != NO_SOCK) sock_close(c); sys_err_set(0); return fail("listener closed"); }
  if (c == NO_SOCK) { sys_err_set(e); return fail("accept failed"); }
  SSL *ssl = SSL_new((SSL_CTX *)lean_get_external_data(ctx));
  if (ssl) SSL_set_fd(ssl, (int)c);
  ERR_clear_error();
  bool ok = ssl && SSL_accept(ssl) == 1;
  mutex_lock(&l->mu);
  for (Pending **p = &l->pending; *p; p = &(*p)->next)
    if (*p == &self) { *p = self.next; break; }
  closed = l->closed;
  mutex_unlock(&l->mu);
  // closed here means closeListener shut this socket down, even if the handshake had just finished
  if (!ok || closed) {
    if (ssl) SSL_free(ssl);
    sock_close(c);
    if (closed) { ERR_clear_error(); sys_err_set(0); return fail("listener closed"); }
    return fail(ssl ? "handshake failed" : "SSL_new failed");
  }
  Conn *conn = (Conn *)malloc(sizeof *conn);
  conn->ssl = ssl;
  conn->fd = c;
  conn->eof = false;
  return lean_io_result_mk_ok(lean_alloc_external(g_tls_conn_class, conn));
}

// OpenSSL 3 reports a TCP close without close_notify as this SSL error, not as SSL_ERROR_SYSCALL.
static bool unexpected_eof(void) {
#ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING
  unsigned long e = ERR_peek_error();
  return ERR_GET_LIB(e) == ERR_LIB_SSL && ERR_GET_REASON(e) == SSL_R_UNEXPECTED_EOF_WHILE_READING;
#else
  return false;
#endif
}

// lean_tls_read conn max: up to `max` bytes of application data (RFC 8446 §5.1 / RFC 5246 §6.2); empty
// once the peer has closed, and at every read after that: its close_notify (RFC 8446 §6.1 / RFC 5246 §7.2.1, SSL_ERROR_ZERO_RETURN)
// or its TCP connection gone (SSL_ERROR_SYSCALL with 0 or, on Windows, a reset; or OpenSSL 3's unexpected-EOF error).
LEAN_EXPORT lean_object *lean_tls_read(b_lean_obj_arg conn, uint32_t max, lean_obj_arg w) {
  sys_err_set(0);
  Conn *c = (Conn *)lean_get_external_data(conn);
  if (!c->ssl) return fail("connection closed");
  lean_object *bytes = lean_alloc_sarray(1, 0, max);
  if (c->eof) return lean_io_result_mk_ok(bytes);
  ERR_clear_error();
  int n = SSL_read(c->ssl, lean_sarray_cptr(bytes), (int)max);
  if (n <= 0) {
    int err = SSL_get_error(c->ssl, n);
    if (err == SSL_ERROR_ZERO_RETURN || (err == SSL_ERROR_SYSCALL && (n == 0 || peer_gone(sys_err()))) ||
        (err == SSL_ERROR_SSL && unexpected_eof())) {
      c->eof = true;
      ERR_clear_error();
      return lean_io_result_mk_ok(bytes);
    }
    lean_dec(bytes);
    return fail("read failed");
  }
  lean_sarray_set_size(bytes, n);
  return lean_io_result_mk_ok(bytes);
}

// lean_tls_write conn bytes: all of `bytes` to the connection.
LEAN_EXPORT lean_object *lean_tls_write(b_lean_obj_arg conn, b_lean_obj_arg bytes, lean_obj_arg w) {
  sys_err_set(0);
  Conn *c = (Conn *)lean_get_external_data(conn);
  if (!c->ssl) return fail("connection closed");
  size_t size = lean_sarray_size(bytes), done = 0;
  const uint8_t *data = lean_sarray_cptr(bytes);
  while (done < size) {
    ERR_clear_error();
    int n = SSL_write(c->ssl, data + done, (int)(size - done));
    if (n <= 0) return fail("write failed");
    done += n;
  }
  return lean_io_result_mk_ok(lean_box(0));
}

// lean_tls_close conn: the TLS session shut down — SSL_shutdown sends close_notify (RFC 8446 §6.1 /
// RFC 5246 §7.2.1), the peer's is not awaited — and the socket closed; later reads and writes fail
// with "connection closed".
LEAN_EXPORT lean_object *lean_tls_close(b_lean_obj_arg conn, lean_obj_arg w) {
  Conn *c = (Conn *)lean_get_external_data(conn);
  if (c->ssl) {
    ERR_clear_error();
    SSL_shutdown(c->ssl);
    ERR_clear_error();
    SSL_free(c->ssl);
    c->ssl = NULL;
  }
  if (c->fd != NO_SOCK) { sock_close(c->fd); c->fd = NO_SOCK; }
  return lean_io_result_mk_ok(lean_box(0));
}
