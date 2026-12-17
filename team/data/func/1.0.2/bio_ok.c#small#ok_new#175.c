static int ok_new(BIO *bi)
{
    BIO_OK_CTX *ctx;

    ctx = (BIO_OK_CTX *)OPENSSL_malloc(sizeof(BIO_OK_CTX));
    if (ctx == NULL)
        return (0);

    ctx->buf_len = 0;
    ctx->buf_off = 0;
    ctx->buf_len_save = 0;
    ctx->buf_off_save = 0;
    ctx->cont = 1;
    ctx->finished = 0;
    ctx->blockout = 0;
    ctx->sigio = 1;

    EVP_MD_CTX_init(&ctx->md);

    bi->init = 0;
    bi->ptr = (char *)ctx;
    bi->flags = 0;
    return (1);
}
