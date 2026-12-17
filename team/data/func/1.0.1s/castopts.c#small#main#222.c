int main(int argc, char **argv)
{
    long count;
    static unsigned char buf[BUFSIZE];
    static char key[16] = { 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0
    };
    CAST_KEY sch;
    double d, tm[16], max = 0;
    int rank[16];
    char *str[16];
    int max_idx = 0, i, num = 0, j;
#ifndef SIGALARM
    long ca, cb, cc, cd, ce;
#endif

    for (i = 0; i < 12; i++) {
        tm[i] = 0.0;
        rank[i] = 0;
    }

#ifndef TIMES
    fprintf(stderr, "To get the most accurate results, try to run this\n");
    fprintf(stderr, "program when this computer is idle.\n");
#endif

    CAST_set_key(&sch, 16, key);

#ifndef SIGALRM
    fprintf(stderr, "First we calculate the approximate speed ...\n");
    count = 10;
    do {
        long i;
        unsigned long data[2];

        count *= 2;
        Time_F(START);
        for (i = count; i; i--)
            CAST_encrypt(data, &sch);
        d = Time_F(STOP);
    } while (d < 3.0);
    ca = count;
    cb = count * 3;
    cc = count * 3 * 8 / BUFSIZE + 1;
    cd = count * 8 / BUFSIZE + 1;

    ce = count / 20 + 1;
# define COND(d) (count != (d))
# define COUNT(d) (d)
#else
# define COND(c) (run)
# define COUNT(d) (count)
    signal(SIGALRM, sig_done);
    alarm(10);
#endif

    time_it(CAST_encrypt_normal, "CAST_encrypt_normal ", 0);
    time_it(CAST_encrypt_ptr, "CAST_encrypt_ptr    ", 1);
    time_it(CAST_encrypt_ptr2, "CAST_encrypt_ptr2   ", 2);
    num += 3;

    str[0] = "<nothing>";
    print_it("CAST_encrypt_normal ", 0);
    max = tm[0];
    max_idx = 0;
    str[1] = "ptr      ";
    print_it("CAST_encrypt_ptr ", 1);
    if (max < tm[1]) {
        max = tm[1];
        max_idx = 1;
    }
    str[2] = "ptr2     ";
    print_it("CAST_encrypt_ptr2 ", 2);
    if (max < tm[2]) {
        max = tm[2];
        max_idx = 2;
    }

    printf("options    CAST ecb/s\n");
    printf("%s %12.2f 100.0%%\n", str[max_idx], tm[max_idx]);
    d = tm[max_idx];
    tm[max_idx] = -2.0;
    max = -1.0;
    for (;;) {
        for (i = 0; i < 3; i++) {
            if (max < tm[i]) {
                max = tm[i];
                j = i;
            }
        }
        if (max < 0.0)
            break;
        printf("%s %12.2f  %4.1f%%\n", str[j], tm[j], tm[j] / d * 100.0);
        tm[j] = -2.0;
        max = -1.0;
    }

    switch (max_idx) {
    case 0:
        printf("-DCAST_DEFAULT_OPTIONS\n");
        break;
    case 1:
        printf("-DCAST_PTR\n");
        break;
    case 2:
        printf("-DCAST_PTR2\n");
        break;
    }
    exit(0);
#if defined(LINT) || defined(OPENSSL_SYS_MSDOS)
    return (0);
#endif
}
