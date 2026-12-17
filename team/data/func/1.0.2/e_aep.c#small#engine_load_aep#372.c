void ENGINE_load_aep(void)
{
    /* Copied from eng_[openssl|dyn].c */
    ENGINE *toadd = engine_aep();
    if (!toadd)
        return;
    ENGINE_add(toadd);
    ENGINE_free(toadd);
    ERR_clear_error();
}
