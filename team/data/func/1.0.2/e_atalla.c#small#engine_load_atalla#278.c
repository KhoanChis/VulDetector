void ENGINE_load_atalla(void)
{
    /* Copied from eng_[openssl|dyn].c */
    ENGINE *toadd = engine_atalla();
    if (!toadd)
        return;
    ENGINE_add(toadd);
    ENGINE_free(toadd);
    ERR_clear_error();
}
