void CRYPTO_set_locking_callback(void (*func) (int mode, int type,
                                               const char *file, int line))
{
    /*
     * Calling this here ensures initialisation before any threads are
     * started.
     */
    OPENSSL_init();
    locking_callback = func;
}
