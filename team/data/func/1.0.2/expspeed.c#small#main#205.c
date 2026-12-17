int main(int argc, char **argv)
{
    BN_CTX *ctx;
    BIGNUM *a, *b, *c, *r;

#if 1
    if (!CRYPTO_set_mem_debug_functions(0, 0, 0, 0, 0))
        abort();
#endif

    ctx = BN_CTX_new();
    a = BN_new();
    b = BN_new();
    c = BN_new();
    r = BN_new();

    while (!RAND_status())
        /* not enough bits */
        RAND_SEED("I demand a manual recount!");

    do_mul_exp(r, a, b, c, ctx);
    return 0;
}
