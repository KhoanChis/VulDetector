main()
{
    int i;
    BIGNUM *n;
    BN_CTX *ctx;
    unsigned char seed_buf[20];
    DSA *dsa;
    int counter, h;
    BIO *bio_err = NULL;

    if (bio_err == NULL)
        bio_err = BIO_new_fp(stderr, BIO_NOCLOSE);

    memcpy(seed_buf, seed, 20);
    dsa = DSA_generate_parameters(1024, seed, 20, &counter, &h, cb, bio_err);

    if (dsa == NULL)
        DSA_print(bio_err, dsa, 0);
}
