TS_RESP *TS_RESP_create_response(TS_RESP_CTX *ctx, BIO *req_bio)
{
    ASN1_OBJECT *policy;
    TS_RESP *response;
    int result = 0;

    TS_RESP_CTX_init(ctx);

    /* Creating the response object. */
    if (!(ctx->response = TS_RESP_new())) {
        TSerr(TS_F_TS_RESP_CREATE_RESPONSE, ERR_R_MALLOC_FAILURE);
        goto end;
    }

    /* Parsing DER request. */
    if (!(ctx->request = d2i_TS_REQ_bio(req_bio, NULL))) {
        TS_RESP_CTX_set_status_info(ctx, TS_STATUS_REJECTION,
                                    "Bad request format or " "system error.");
        TS_RESP_CTX_add_failure_info(ctx, TS_INFO_BAD_DATA_FORMAT);
        goto end;
    }

    /* Setting default status info. */
    if (!TS_RESP_CTX_set_status_info(ctx, TS_STATUS_GRANTED, NULL))
        goto end;

    /* Checking the request format. */
    if (!TS_RESP_check_request(ctx))
        goto end;

    /* Checking acceptable policies. */
    if (!(policy = TS_RESP_get_policy(ctx)))
        goto end;

    /* Creating the TS_TST_INFO object. */
    if (!(ctx->tst_info = TS_RESP_create_tst_info(ctx, policy)))
        goto end;

    /* Processing extensions. */
    if (!TS_RESP_process_extensions(ctx))
        goto end;

    /* Generating the signature. */
    if (!TS_RESP_sign(ctx))
        goto end;

    /* Everything was successful. */
    result = 1;
 end:
    if (!result) {
        TSerr(TS_F_TS_RESP_CREATE_RESPONSE, TS_R_RESPONSE_SETUP_ERROR);
        if (ctx->response != NULL) {
            if (TS_RESP_CTX_set_status_info_cond(ctx,
                                                 TS_STATUS_REJECTION,
                                                 "Error during response "
                                                 "generation.") == 0) {
                TS_RESP_free(ctx->response);
                ctx->response = NULL;
            }
        }
    }
    response = ctx->response;
    ctx->response = NULL;       /* Ownership will be returned to caller. */
    TS_RESP_CTX_cleanup(ctx);
    return response;
}
