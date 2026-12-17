void do_fp(FILE *f)
{
    RIPEMD160_CTX c;
    unsigned char md[RIPEMD160_DIGEST_LENGTH];
    int fd;
    int i;
    static unsigned char buf[BUFSIZE];

    fd = fileno(f);
    RIPEMD160_Init(&c);
    for (;;) {
        i = read(fd, buf, BUFSIZE);
        if (i <= 0)
            break;
        RIPEMD160_Update(&c, buf, (unsigned long)i);
    }
    RIPEMD160_Final(&(md[0]), &c);
    pt(md);
}
