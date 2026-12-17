int main(argc, argv)
int argc;
char *argv[];
{
    BIGNUM *rand;
    int num = 256;

    /*
     * we should really call RAND_seed(char *bytes,int num); to fully
     * initalise the random number generator
     */
    if (argc >= 2) {
        num = atoi(argv[1]);
        if (num == 0)
            num = 256;
    }

    fprintf(stderr, "generate a strong prime\n");
    rand = BN_generate_prime(NULL, num, 1, NULL, NULL, callback, NULL);
    /* change the third parameter to 1 for a strong prime */
    fprintf(stderr, "\n");

    BN_print_fp(stdout, rand);
    fprintf(stdout, "\n");
    BN_free(rand);
    exit(0);
    return (0);
}
