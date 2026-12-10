/* Drive OpenSSL EVP AES-GCM for independent known-key interoperability tests. */
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LIMIT 65536

static int unhex(const char *text, unsigned char *bytes, size_t capacity) {
    size_t size = strlen(text);
    if (size % 2 || size / 2 > capacity) return -1;
    for (size_t i = 0; i < size / 2; i++) {
        unsigned value;
        char pair[3] = {text[2*i], text[2*i+1], 0};
        if (strspn(pair, "0123456789abcdefABCDEF") != 2 || sscanf(pair, "%2x", &value) != 1) return -1;
        bytes[i] = (unsigned char)value;
    }
    return (int)(size / 2);
}

static int read_input(const char *path, unsigned char *data) {
    FILE *file = fopen(path, "rb");
    if (!file) return -1;
    size_t size = fread(data, 1, LIMIT + 1, file);
    int bad = ferror(file) || size > LIMIT;
    fclose(file);
    return bad ? -1 : (int)size;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        puts(OpenSSL_version(OPENSSL_VERSION));
        return 0;
    }
    if (argc != 7 && argc != 8) return 2;
    int encrypting = strcmp(argv[1], "encrypt") == 0;
    if ((!encrypting && strcmp(argv[1], "decrypt") != 0) || argc != (encrypting ? 7 : 8)) return 2;
    unsigned char key[32], iv[12], tag[16];
    int key_size = unhex(argv[2], key, sizeof(key));
    if ((key_size != 16 && key_size != 32) || unhex(argv[3], iv, sizeof(iv)) != 12) return 2;
    if (!encrypting && unhex(argv[7], tag, sizeof(tag)) != 16) return 2;
    unsigned char *input = malloc(LIMIT + 1), *aad = malloc(LIMIT + 1), *output = malloc(LIMIT + 32);
    if (!input || !aad || !output) return 3;
    int input_size = read_input(argv[4], input), aad_size = read_input(argv[5], aad);
    if (input_size < 0 || aad_size < 0) return 2;
    const EVP_CIPHER *cipher = key_size == 16 ? EVP_aes_128_gcm() : EVP_aes_256_gcm();
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    int size = 0, final_size = 0, ignored = 0;
    int ok = context && EVP_CipherInit_ex(context, cipher, NULL, NULL, NULL, encrypting) == 1
        && EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1
        && EVP_CipherInit_ex(context, NULL, NULL, key, iv, encrypting) == 1
        && EVP_CipherUpdate(context, NULL, &ignored, aad, aad_size) == 1
        && EVP_CipherUpdate(context, output, &size, input, input_size) == 1;
    if (ok && !encrypting) ok = EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1;
    if (ok) ok = EVP_CipherFinal_ex(context, output + size, &final_size) == 1;
    if (ok && encrypting) ok = EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
    if (ok) {
        FILE *file = fopen(argv[6], "wb");
        if (!file) ok = 0;
        else {
            ok = fwrite(output, 1, (size_t)(size + final_size), file) == (size_t)(size + final_size);
            if (fclose(file) != 0) ok = 0;
        }
    }
    if (ok && encrypting) {
        for (size_t i = 0; i < sizeof(tag); i++) printf("%02x", tag[i]);
        puts("");
    }
    EVP_CIPHER_CTX_free(context);
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(output, LIMIT + 32);
    free(input); free(aad); free(output);
    return ok ? 0 : 1;
}