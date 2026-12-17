int main(int argc, char *argv[])
{
    int i, err = 0;
    IDEA_KEY_SCHEDULE key, dkey;
    unsigned char iv[8];

    idea_set_encrypt_key(k, &key);
    idea_ecb_encrypt(in, out, &key);
    if (memcmp(out, c, 8) != 0) {
        printf("ecb idea error encrypting\n");
        printf("got     :");
        for (i = 0; i < 8; i++)
            printf("%02X ", out[i]);
        printf("\n");
        printf("expected:");
        for (i = 0; i < 8; i++)
            printf("%02X ", c[i]);
        err = 20;
        printf("\n");
    }

    idea_set_decrypt_key(&key, &dkey);
    idea_ecb_encrypt(c, out, &dkey);
    if (memcmp(out, in, 8) != 0) {
        printf("ecb idea error decrypting\n");
        printf("got     :");
        for (i = 0; i < 8; i++)
            printf("%02X ", out[i]);
        printf("\n");
        printf("expected:");
        for (i = 0; i < 8; i++)
            printf("%02X ", in[i]);
        printf("\n");
        err = 3;
    }

    if (err == 0)
        printf("ecb idea ok\n");

    memcpy(iv, k, 8);
    idea_cbc_encrypt((unsigned char *)text, out, strlen(text) + 1, &key, iv,
                     1);
    memcpy(iv, k, 8);
    idea_cbc_encrypt(out, out, 8, &dkey, iv, 0);
    idea_cbc_encrypt(&(out[8]), &(out[8]), strlen(text) + 1 - 8, &dkey, iv,
                     0);
    if (memcmp(text, out, strlen(text) + 1) != 0) {
        printf("cbc idea bad\n");
        err = 4;
    } else
        printf("cbc idea ok\n");

    printf("cfb64 idea ");
    if (cfb64_test(cfb_cipher64)) {
        printf("bad\n");
        err = 5;
    } else
        printf("ok\n");

# ifdef OPENSSL_SYS_NETWARE
    if (err)
        printf("ERROR: %d\n", err);
# endif
    EXIT(err);
    return (err);
}
