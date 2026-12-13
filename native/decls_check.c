// Built by `lake build declsCheck` where OpenSSL's headers are installed: a declaration or constant of
// leantls_openssl.h that disagrees with them is a compile error.
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#define LEANTLS_CHECK_DECLS
#include "leantls_openssl.h"
_Static_assert(sizeof(struct v3_ext_ctx) <= 16 * sizeof(void *), "v3_ext_ctx storage");
