int main(int argc, char *argv[])
{
    int ret = 0;
    unsigned char md[MDC2_DIGEST_LENGTH];
    int i;
    EVP_MD_CTX c;
    static char *text = "Now is the time for all ";

# ifdef CHARSET_EBCDIC
    ebcdic2ascii(text, text, strlen(text));
# endif

    EVP_MD_CTX_init(&c);
    EVP_DigestInit_ex(&c, EVP_mdc2(), NULL);
    EVP_DigestUpdate(&c, (unsigned char *)text, strlen(text));
    EVP_DigestFinal_ex(&c, &(md[0]), NULL);

    if (memcmp(md, pad1, MDC2_DIGEST_LENGTH) != 0) {
        for (i = 0; i < MDC2_DIGEST_LENGTH; i++)
            printf("%02X", md[i]);
        printf(" <- generated\n");
        for (i = 0; i < MDC2_DIGEST_LENGTH; i++)
            printf("%02X", pad1[i]);
        printf(" <- correct\n");
        ret = 1;
    } else
        printf("pad1 - ok\n");

    EVP_DigestInit_ex(&c, EVP_mdc2(), NULL);
    /* FIXME: use a ctl function? */
    ((MDC2_CTX *)c.md_data)->pad_type = 2;
    EVP_DigestUpdate(&c, (unsigned char *)text, strlen(text));
    EVP_DigestFinal_ex(&c, &(md[0]), NULL);

    if (memcmp(md, pad2, MDC2_DIGEST_LENGTH) != 0) {
        for (i = 0; i < MDC2_DIGEST_LENGTH; i++)
            printf("%02X", md[i]);
        printf(" <- generated\n");
        for (i = 0; i < MDC2_DIGEST_LENGTH; i++)
            printf("%02X", pad2[i]);
        printf(" <- correct\n");
        ret = 1;
    } else
        printf("pad2 - ok\n");

    EVP_MD_CTX_cleanup(&c);
# ifdef OPENSSL_SYS_NETWARE
    if (ret)
        printf("ERROR: %d\n", ret);
# endif
    EXIT(ret);
    return (ret);
}
