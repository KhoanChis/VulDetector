static TS_VERIFY_CTX *create_verify_ctx(char *data, char *digest,
                                        char *queryfile,
                                        char *ca_path, char *ca_file,
                                        char *untrusted)
{
    TS_VERIFY_CTX *ctx = NULL;
    BIO *input = NULL;
    TS_REQ *request = NULL;
    int ret = 0;

    if (data != NULL || digest != NULL) {
        if (!(ctx = TS_VERIFY_CTX_new()))
            goto err;
        ctx->flags = TS_VFY_VERSION | TS_VFY_SIGNER;
        if (data != NULL) {
            ctx->flags |= TS_VFY_DATA;
            if (!(ctx->data = BIO_new_file(data, "rb")))
                goto err;
        } else if (digest != NULL) {
            long imprint_len;
            ctx->flags |= TS_VFY_IMPRINT;
            if (!(ctx->imprint = string_to_hex(digest, &imprint_len))) {
                BIO_printf(bio_err, "invalid digest string\n");
                goto err;
            }
            ctx->imprint_len = imprint_len;
        }

    } else if (queryfile != NULL) {
        /*
         * The request has just to be read, decoded and converted to a verify
         * context object.
         */
        if (!(input = BIO_new_file(queryfile, "rb")))
            goto err;
        if (!(request = d2i_TS_REQ_bio(input, NULL)))
            goto err;
        if (!(ctx = TS_REQ_to_TS_VERIFY_CTX(request, NULL)))
            goto err;
    } else
        return NULL;

    /* Add the signature verification flag and arguments. */
    ctx->flags |= TS_VFY_SIGNATURE;

    /* Initialising the X509_STORE object. */
    if (!(ctx->store = create_cert_store(ca_path, ca_file)))
        goto err;

    /* Loading untrusted certificates. */
    if (untrusted && !(ctx->certs = TS_CONF_load_certs(untrusted)))
        goto err;

    ret = 1;
 err:
    if (!ret) {
        TS_VERIFY_CTX_free(ctx);
        ctx = NULL;
    }
    BIO_free_all(input);
    TS_REQ_free(request);
    return ctx;
}
