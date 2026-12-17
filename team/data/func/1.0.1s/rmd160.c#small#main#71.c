int main(int argc, char **argv)
{
    int i, err = 0;
    FILE *IN;

    if (argc == 1) {
        do_fp(stdin);
    } else {
        for (i = 1; i < argc; i++) {
            IN = fopen(argv[i], "r");
            if (IN == NULL) {
                perror(argv[i]);
                err++;
                continue;
            }
            printf("RIPEMD160(%s)= ", argv[i]);
            do_fp(IN);
            fclose(IN);
        }
    }
    exit(err);
}
