/*
 * starter harness for the CMS decrypt path.
 *
 * stock fuzz/cms.c parses a CMS blob and writes it back out.
 * this one also calls CMS_decrypt, which is the path the
 * CVE-2025-15467 fix touched. the recipient key and cert are
 * OpenSSL's own test pair (serverkey.pem, servercert.pem),
 * loaded once from the current directory. the regression
 * input in this repo was made for that pair.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

static EVP_PKEY *pkey;
static X509 *cert;

static int load_recipient(void)
{
    BIO *bio = NULL;
    const char *cert_path = getenv("CMS_HARNESS_CERT");
    const char *key_path = getenv("CMS_HARNESS_KEY");
    int ok = 0;

    if (pkey != NULL)
        return 1;
    if (cert_path == NULL)
        cert_path = "servercert.pem";
    if (key_path == NULL)
        key_path = "serverkey.pem";

    bio = BIO_new_file(cert_path, "r");
    if (bio == NULL)
        goto end;
    cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    BIO_free(bio);
    bio = BIO_new_file(key_path, "r");
    if (bio == NULL)
        goto end;
    pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    bio = NULL;
    ok = cert != NULL && pkey != NULL;
end:
    BIO_free(bio);
    return ok;
}

/* returns 1 for decrypt ok, 0 for decrypt failed, -1 for parse failed */
static int do_cms(const unsigned char *data, size_t len)
{
    BIO *in = NULL, *out = NULL;
    CMS_ContentInfo *cms = NULL;
    int ret = -1;

    if (!load_recipient())
        return -1;

    in = BIO_new_mem_buf(data, (int)len);
    if (in == NULL)
        goto end;
    if (len >= 5 && memcmp(data, "-----", 5) == 0) {
        /* pem input: decode to der first, then parse it the same way */
        char *name = NULL, *header = NULL;
        unsigned char *der = NULL;
        long der_len = 0;

        if (PEM_read_bio(in, &name, &header, &der, &der_len) == 1) {
            BIO *der_bio = BIO_new_mem_buf(der, (int)der_len);

            if (der_bio != NULL) {
                cms = d2i_CMS_bio(der_bio, NULL);
                BIO_free(der_bio);
            }
        }
        OPENSSL_free(name);
        OPENSSL_free(header);
        OPENSSL_free(der);
    } else {
        cms = d2i_CMS_bio(in, NULL);
    }
    if (cms == NULL)
        goto end;

    out = BIO_new(BIO_s_mem());
    if (out == NULL)
        goto end;
    ret = CMS_decrypt(cms, pkey, cert, NULL, out, 0) ? 1 : 0;
end:
    BIO_free(out);
    BIO_free(in);
    CMS_ContentInfo_free(cms);
    return ret;
}

int FuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;
    (void)do_cms(data, size);
    ERR_clear_error();
    return 0;
}

int main(int argc, char **argv)
{
    FILE *f;
    unsigned char *buf;
    long len;
    int ret;
    unsigned long err;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <cms input file>\n", argv[0]);
        return 2;
    }
    f = fopen(argv[1], "rb");
    if (f == NULL) {
        perror("fopen");
        return 2;
    }
    if (fseek(f, 0, SEEK_END) != 0 || (len = ftell(f)) < 0 ||
        fseek(f, 0, SEEK_SET) != 0) {
        perror("seek");
        fclose(f);
        return 2;
    }
    buf = malloc(len > 0 ? (size_t)len : 1);
    if (buf == NULL || fread(buf, 1, (size_t)len, f) != (size_t)len) {
        fprintf(stderr, "read failed\n");
        free(buf);
        fclose(f);
        return 2;
    }
    fclose(f);

    ret = do_cms(buf, (size_t)len);
    if (ret < 0) {
        err = ERR_get_error();
        printf("parse failed%s%s\n",
               err != 0 ? ": " : "", err != 0 ? ERR_error_string(err, NULL) : "");
        free(buf);
        return 1;
    }
    if (ret == 0) {
        err = ERR_get_error();
        printf("decrypt failed%s%s\n",
               err != 0 ? ": " : "", err != 0 ? ERR_error_string(err, NULL) : "");
        free(buf);
        return 0;
    }
    printf("decrypt ok\n");
    free(buf);
    return 0;
}
