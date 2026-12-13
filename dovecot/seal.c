// Encrypt or recover one Maildir file through Dovecot's own stream implementation.
// stdin is a PKCS#8 key pipe. The other two descriptors are regular files.
#include "lib.h"
#include "dcrypt.h"
#include "dcrypt-iostream.h"
#include "istream.h"
#include "istream-decrypt.h"
#include "ostream.h"
#include "ostream-encrypt.h"
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    bool decrypt = argc == 4 && strcmp(argv[3], "--decrypt") == 0;
    if (argc != 3 && !decrypt) return 1;
    int src = atoi(argv[1]), dst = atoi(argv[2]);
    char pem[4096] = {0};
    if (fread(pem, 1, sizeof pem, stdin) == sizeof pem || !feof(stdin)) return 1;

    lib_init();
    const char *error;
    struct dcrypt_private_key *priv;
    struct dcrypt_public_key *pub;
    if (!dcrypt_initialize(NULL, NULL, &error) ||
        !dcrypt_key_load_private(&priv, pem, NULL, NULL, &error))
        i_fatal("Cannot load encryption key");

    struct ostream *file = o_stream_create_fd_file(dst, 0, FALSE);
    if (decrypt) {
        struct istream *raw = i_stream_create_fd(src, 65536);
        struct istream *in = i_stream_create_decrypt(raw, priv);
        const unsigned char *data;
        size_t len;
        while (i_stream_read_data(in, &data, &len, 0) > 0) {
            o_stream_nsend(file, data, len);
            i_stream_skip(in, len);
        }
        // The authentication tag is only verified at the end of the stream.
        if (in->stream_errno || !in->eof || o_stream_finish(file) <= 0)
            i_fatal("Decryption failed");
        i_stream_unref(&in);
        i_stream_unref(&raw);
        o_stream_unref(&file);
        dcrypt_key_unref_private(&priv);
        lib_deinit();
        return 0;
    }
    dcrypt_key_convert_private_to_public(priv, &pub);
    struct ostream *out = o_stream_create_encrypt(file, "aes-256-gcm-sha256",
                                                  pub, IO_STREAM_ENC_INTEGRITY_AEAD);
    unsigned char buf[65536];
    ssize_t n;
    while ((n = read(src, buf, sizeof buf)) > 0)
        o_stream_nsend(out, buf, n);
    if (n < 0 || o_stream_finish(out) <= 0 || o_stream_finish(file) <= 0)
        i_fatal("Encryption failed");
    o_stream_unref(&out);
    o_stream_unref(&file);

    // Check the authentication tag and compare every byte before cutover.
    if (lseek(src, 0, SEEK_SET) || lseek(dst, 0, SEEK_SET)) return 1;
    struct istream *raw = i_stream_create_fd(dst, sizeof buf);
    struct istream *in = i_stream_create_decrypt(raw, priv);
    const unsigned char *data;
    size_t len;
    while (i_stream_read_data(in, &data, &len, 0) > 0) {
        if (len > sizeof buf || read(src, buf, len) != (ssize_t)len ||
            memcmp(data, buf, len) != 0) return 1;
        i_stream_skip(in, len);
    }
    if (in->stream_errno || !in->eof || read(src, buf, 1) != 0) return 1;
    i_stream_unref(&in);
    i_stream_unref(&raw);
    dcrypt_key_unref_private(&priv);
    dcrypt_key_unref_public(&pub);
    lib_deinit();
    return 0;
}
