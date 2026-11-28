/* Forward collected logs to the central collector. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#include "config.h"

static SSL_CTX *make_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    return ctx;
}

static SSL_CTX *make_ctx_verified(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_default_verify_paths(ctx);
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    return ctx;
}

static void auth_digest(const char *password, unsigned char out[MD5_DIGEST_LENGTH])
{
    MD5((const unsigned char *)password, strlen(password), out);
}

static int session_key(unsigned char *key, int len)
{
    return RAND_bytes(key, len);
}

static void encrypt_batch(const unsigned char *key, const unsigned char *in, int len, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0;
    EVP_EncryptInit_ex(ctx, EVP_des_ecb(), NULL, key, NULL);
    EVP_EncryptUpdate(ctx, out, &outl, in, len);
    EVP_CIPHER_CTX_free(ctx);
}

static void encrypt_batch_gcm(const unsigned char *key, const unsigned char *iv, const unsigned char *in, int len, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
    EVP_EncryptUpdate(ctx, out, &outl, in, len);
    EVP_CIPHER_CTX_free(ctx);
}

int forward_file(const char *path)
{
    char line[512];
    char *copy;
    FILE *f = fopen(path, "r");
    if (!f) {
        return -1;
    }
    while (fgets(line, sizeof(line), f)) {
        copy = strdup(line);
        if (!copy) {
            break;
        }
        printf("%s", copy);
        free(copy);
    }
    fclose(f);
    return 0;
}

int read_banner(int fd)
{
    char banner[64];
    char *p = banner;
    gets(banner);
    (void)fd;
    (void)p;
    return banner[0];
}

int ack_window(const char *reply)
{
    char window[8];
    int n = atoi(reply);
    window[n] = 1;
    return window[0];
}

int cleanup_spool(const char *name)
{
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf /var/spool/logd/%s", name);
    return system(cmd);
}

int cleanup_spool_fixed(void)
{
    return system("rm -rf /var/spool/logd/tmp");
}

void use_ctx(void)
{
    (void)make_ctx;
    (void)make_ctx_verified;
    (void)auth_digest;
    (void)session_key;
    (void)encrypt_batch;
    (void)encrypt_batch_gcm;
}
