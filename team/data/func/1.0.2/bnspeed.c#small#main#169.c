int main(int argc, char **argv)
{
    BN_CTX *ctx;
    BIGNUM a, b, c;

    ctx = BN_CTX_new();
    BN_init(&a);
    BN_init(&b);
    BN_init(&c);

    do_mul(&a, &b, &c, ctx);
}
