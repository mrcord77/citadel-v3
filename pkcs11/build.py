"""Build the Linux token with p11-kit's ABI declarations."""
import os
import re
import subprocess
import sysconfig
from pathlib import Path
from cffi import FFI

header = Path(os.environ.get("PKCS11_HEADER", "/usr/include/p11-kit-1/p11-kit/pkcs11.h")).resolve()
source = subprocess.check_output(["gcc", "-E", "-P", str(header)], text=True)
end = source.index("};", source.index("struct _CK_FUNCTION_LIST\n{")) + 2
abi = re.sub(r"; CK_RV C_\w+ \([^\n]*;", ";", source[:end])
runtime = Path(__file__).with_name("token_impl.py").read_text()
constants = sorted(set(re.findall(r"\bCK[A-Z]*_[A-Z0-9_]+\b", runtime)))
builder = FFI()
builder.cdef(abi + "\n" + "\n".join(f"#define {name} ..." for name in constants))
builder.cdef("int verify_ml65(const unsigned char *, size_t, const unsigned char *, size_t, const unsigned char *, size_t);")
builder.embedding_api("extern int citadel_table(struct _CK_FUNCTION_LIST **);")
builder.set_source("_citadel_token", f"""
#include <dlfcn.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
int verify_ml65(const unsigned char *der, size_t n, const unsigned char *msg,
                size_t len, const unsigned char *sig, size_t slen) {{
    const unsigned char *p = der;
    EVP_PKEY *key = d2i_PUBKEY(NULL, &p, n);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int result = -1;
    if (key && p == der + n && EVP_PKEY_is_a(key, "ML-DSA-65") && ctx &&
        EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, key) == 1)
        result = EVP_DigestVerify(ctx, sig, slen, msg, len);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return result;
}}
#include "{header}"
extern int citadel_table(CK_FUNCTION_LIST_PTR_PTR);
CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR out) {{
    if (!out) return CKR_ARGUMENTS_BAD;
    *out = NULL;
    void *python = dlopen("{sysconfig.get_config_var('LDLIBRARY')}", RTLD_NOW | RTLD_GLOBAL | RTLD_NOLOAD);
    if (!python) return CKR_LIBRARY_LOAD_FAILED;
    int ok = citadel_table(out);
    dlclose(python);
    return ok && *out ? CKR_OK : CKR_GENERAL_ERROR;
}}
""", libraries=["crypto"], extra_link_args=["-Wl,-Bsymbolic-functions", "-Wl,-z,nodelete"])
builder.embedding_init_code(runtime)
builder.compile(target="libcitadel-pkcs11.so")
