void ERR_unload_GOST_strings(void)
{
    if (GOST_error_init == 0) {
#ifndef OPENSSL_NO_ERR
        ERR_unload_strings(GOST_lib_error_code, GOST_str_functs);
        ERR_unload_strings(GOST_lib_error_code, GOST_str_reasons);
#endif

#ifdef GOST_LIB_NAME
        ERR_unload_strings(0, GOST_lib_name);
#endif
        GOST_error_init = 1;
    }
}
