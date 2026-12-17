void gost_param_free()
{
    int i;
    for (i = 0; i <= GOST_PARAM_MAX; i++)
        if (gost_params[i] != NULL) {
            OPENSSL_free(gost_params[i]);
            gost_params[i] = NULL;
        }

}
