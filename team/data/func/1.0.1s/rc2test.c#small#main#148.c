int main(int argc, char *argv[])
{
    int i, n, err = 0;
    RC2_KEY key;
    unsigned char buf[8], buf2[8];

    for (n = 0; n < 4; n++) {
        RC2_set_key(&key, 16, &(RC2key[n][0]), 0 /* or 1024 */ );

        RC2_ecb_encrypt(&(RC2plain[n][0]), buf, &key, RC2_ENCRYPT);
        if (memcmp(&(RC2cipher[n][0]), buf, 8) != 0) {
            printf("ecb rc2 error encrypting\n");
            printf("got     :");
            for (i = 0; i < 8; i++)
                printf("%02X ", buf[i]);
            printf("\n");
            printf("expected:");
            for (i = 0; i < 8; i++)
                printf("%02X ", RC2cipher[n][i]);
            err = 20;
            printf("\n");
        }

        RC2_ecb_encrypt(buf, buf2, &key, RC2_DECRYPT);
        if (memcmp(&(RC2plain[n][0]), buf2, 8) != 0) {
            printf("ecb RC2 error decrypting\n");
            printf("got     :");
            for (i = 0; i < 8; i++)
                printf("%02X ", buf[i]);
            printf("\n");
            printf("expected:");
            for (i = 0; i < 8; i++)
                printf("%02X ", RC2plain[n][i]);
            printf("\n");
            err = 3;
        }
    }

    if (err == 0)
        printf("ecb RC2 ok\n");
# ifdef undef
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
# endif

# ifdef OPENSSL_SYS_NETWARE
    if (err)
        printf("ERROR: %d\n", err);
# endif
    EXIT(err);
    return (err);
}
