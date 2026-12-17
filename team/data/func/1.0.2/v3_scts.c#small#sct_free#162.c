static void SCT_free(SCT *sct)
{
    if (sct) {
        if (sct->sct)
            OPENSSL_free(sct->sct);
        OPENSSL_free(sct);
    }
}
