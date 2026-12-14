// The part of OpenSSL 3's API the shim uses, declared by hand: the C compiler in Lean's Windows
// toolchain has no OpenSSL headers, only the libraries. `lake build declsCheck` checks it on Linux.
#include <stddef.h>
#include <stdint.h>

typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_method_st SSL_METHOD;
typedef struct bio_st BIO;
typedef struct x509_st X509;
typedef struct X509_name_st X509_NAME;
typedef struct X509_extension_st X509_EXTENSION;
typedef struct X509_req_st X509_REQ;
typedef struct X509_crl_st X509_CRL;
typedef struct x509_store_ctx_st X509_STORE_CTX;
typedef struct v3_ext_ctx X509V3_CTX;
typedef struct asn1_string_st ASN1_INTEGER;
typedef struct asn1_string_st ASN1_TIME;
typedef struct evp_pkey_st EVP_PKEY;
typedef struct evp_md_st EVP_MD;
typedef struct evp_cipher_st EVP_CIPHER;
typedef struct ossl_lib_ctx_st OSSL_LIB_CTX;
typedef struct ossl_init_settings_st OPENSSL_INIT_SETTINGS;
struct lhash_st_CONF_VALUE;

unsigned long ERR_get_error(void);
unsigned long ERR_peek_error(void);
void ERR_error_string_n(unsigned long e, char *buf, size_t len);
void ERR_clear_error(void);

int OPENSSL_init_ssl(uint64_t opts, const OPENSSL_INIT_SETTINGS *settings);
const SSL_METHOD *TLS_server_method(void);
SSL_CTX *SSL_CTX_new(const SSL_METHOD *meth);
void SSL_CTX_free(SSL_CTX *ctx);
long SSL_CTX_ctrl(SSL_CTX *ctx, int cmd, long larg, void *parg);
void SSL_CTX_set_verify(SSL_CTX *ctx, int mode, int (*callback)(int, X509_STORE_CTX *));
int SSL_CTX_use_certificate_chain_file(SSL_CTX *ctx, const char *file);
int SSL_CTX_use_PrivateKey_file(SSL_CTX *ctx, const char *file, int type);
int SSL_CTX_check_private_key(const SSL_CTX *ctx);
SSL *SSL_new(SSL_CTX *ctx);
void SSL_free(SSL *ssl);
int SSL_set_fd(SSL *s, int fd);
int SSL_accept(SSL *ssl);
int SSL_read(SSL *ssl, void *buf, int num);
int SSL_write(SSL *ssl, const void *buf, int num);
int SSL_get_error(const SSL *s, int ret_code);
int SSL_shutdown(SSL *s);

EVP_PKEY *EVP_PKEY_Q_keygen(OSSL_LIB_CTX *libctx, const char *propq, const char *type, ...);
void EVP_PKEY_free(EVP_PKEY *pkey);
const EVP_MD *EVP_sha256(void);

X509 *X509_new(void);
void X509_free(X509 *a);
int X509_set_version(X509 *x, long version);
ASN1_INTEGER *X509_get_serialNumber(X509 *x);
int ASN1_INTEGER_set(ASN1_INTEGER *a, long v);
ASN1_TIME *X509_gmtime_adj(ASN1_TIME *s, long adj);
ASN1_TIME *X509_time_adj_ex(ASN1_TIME *s, int offset_day, long offset_sec, time_t *t);
ASN1_TIME *X509_getm_notBefore(const X509 *x);
ASN1_TIME *X509_getm_notAfter(const X509 *x);
int X509_set_pubkey(X509 *x, EVP_PKEY *pkey);
X509_NAME *X509_get_subject_name(const X509 *a);
int X509_NAME_add_entry_by_txt(X509_NAME *name, const char *field, int type, const unsigned char *bytes,
                               int len, int loc, int set);
int X509_set_issuer_name(X509 *x, const X509_NAME *name);
void X509V3_set_ctx(X509V3_CTX *ctx, X509 *issuer, X509 *subject, X509_REQ *req, X509_CRL *crl, int flags);
X509_EXTENSION *X509V3_EXT_conf(struct lhash_st_CONF_VALUE *conf, X509V3_CTX *ctx, const char *name,
                                const char *value);
int X509_add_ext(X509 *x, X509_EXTENSION *ex, int loc);
void X509_EXTENSION_free(X509_EXTENSION *a);
int X509_sign(X509 *x, EVP_PKEY *pkey, const EVP_MD *md);

BIO *BIO_new_file(const char *filename, const char *mode);
int BIO_free(BIO *a);
long BIO_ctrl(BIO *bp, int cmd, long larg, void *parg);
int PEM_write_bio_PrivateKey(BIO *bp, const EVP_PKEY *x, const EVP_CIPHER *enc, const unsigned char *kstr,
                             int klen, int (*cb)(char *, int, int, void *), void *u);
int PEM_write_bio_X509(BIO *bp, const X509 *x);

// A constant of OpenSSL's headers: defined here, or compared with the header's when checking.
#ifdef LEANTLS_CHECK_DECLS
#define LEANTLS_CONST(name, value) _Static_assert((name) == (value), #name);
#else
#define LEANTLS_CONST(name, value) enum { name = (value) };
#endif
LEANTLS_CONST(SSL_ERROR_SSL, 1)
LEANTLS_CONST(SSL_ERROR_SYSCALL, 5)
LEANTLS_CONST(SSL_ERROR_ZERO_RETURN, 6)
LEANTLS_CONST(SSL_VERIFY_NONE, 0)
LEANTLS_CONST(SSL_FILETYPE_PEM, 1)
LEANTLS_CONST(SSL_CTRL_SET_MIN_PROTO_VERSION, 123)
LEANTLS_CONST(TLS1_2_VERSION, 0x0303)
LEANTLS_CONST(MBSTRING_ASC, 0x1001)
LEANTLS_CONST(BIO_CTRL_FLUSH, 11)
LEANTLS_CONST(ERR_LIB_SSL, 20)
LEANTLS_CONST(SSL_R_UNEXPECTED_EOF_WHILE_READING, 294)
LEANTLS_CONST(OPENSSL_INIT_LOAD_CRYPTO_STRINGS, 0x00000002)
LEANTLS_CONST(OPENSSL_INIT_LOAD_SSL_STRINGS, 0x00200000)

#ifndef LEANTLS_CHECK_DECLS
// What OpenSSL's headers define as macros or inline functions over the calls above.
#define SSL_R_UNEXPECTED_EOF_WHILE_READING SSL_R_UNEXPECTED_EOF_WHILE_READING
#define SSL_library_init() OPENSSL_init_ssl(0, NULL)
#define SSL_load_error_strings() \
  OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL)
#define SSL_CTX_set_min_proto_version(ctx, version) \
  SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, version, NULL)
#define EVP_RSA_gen(bits) EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)(0 + (bits)))
#define BIO_flush(b) ((int)BIO_ctrl(b, BIO_CTRL_FLUSH, 0, NULL))
#define ERR_SYSTEM_ERROR(e) (((e) & 0x80000000UL) != 0)
#define ERR_GET_LIB(e) (ERR_SYSTEM_ERROR(e) ? 2 : (int)(((e) >> 23) & 0xFF))
#define ERR_GET_REASON(e) (ERR_SYSTEM_ERROR(e) ? (int)((e) & 0x7FFFFFFF) : (int)((e) & 0x7FFFFF))
// Storage for OpenSSL's `struct v3_ext_ctx` (eight words in OpenSSL 3), which X509V3_set_ctx fills.
struct v3_ext_ctx { void *storage[16]; };
#define X509V3_set_ctx_nodb(ctx) memset(ctx, 0, sizeof *(ctx))
#endif
