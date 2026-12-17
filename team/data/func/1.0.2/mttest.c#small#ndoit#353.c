int ndoit(SSL_CTX *ssl_ctx[2])
{
    int i;
    int ret;
    char *ctx[4];

    ctx[0] = (char *)ssl_ctx[0];
    ctx[1] = (char *)ssl_ctx[1];

    if (reconnect) {
        ctx[2] = (char *)SSL_new(ssl_ctx[0]);
        ctx[3] = (char *)SSL_new(ssl_ctx[1]);
    } else {
        ctx[2] = NULL;
        ctx[3] = NULL;
    }

    fprintf(stdout, "started thread %lu\n", CRYPTO_thread_id());
    for (i = 0; i < number_of_loops; i++) {
/*-     fprintf(stderr,"%4d %2d ctx->ref (%3d,%3d)\n",
            CRYPTO_thread_id(),i,
            ssl_ctx[0]->references,
            ssl_ctx[1]->references); */
/*      pthread_delay_np(&tm); */

        ret = doit(ctx);
        if (ret != 0) {
            fprintf(stdout, "error[%d] %lu - %d\n",
                    i, CRYPTO_thread_id(), ret);
            return (ret);
        }
    }
    fprintf(stdout, "DONE %lu\n", CRYPTO_thread_id());
    if (reconnect) {
        SSL_free((SSL *)ctx[2]);
        SSL_free((SSL *)ctx[3]);
    }
#ifdef OPENSSL_SYS_NETWARE
    MPKSemaphoreSignal(ThreadSem);
#endif
    return (0);
}
