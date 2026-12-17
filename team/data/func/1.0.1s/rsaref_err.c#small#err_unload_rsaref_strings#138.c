static void ERR_unload_RSAREF_strings(void)
{
    if (RSAREF_error_init == 0) {
#ifndef OPENSSL_NO_ERR
        ERR_unload_strings(RSAREF_lib_error_code, RSAREF_str_functs);
        ERR_unload_strings(RSAREF_lib_error_code, RSAREF_str_reasons);
#endif

#ifdef RSAREF_LIB_NAME
        ERR_unload_strings(0, RSAREF_lib_name);
#endif
        RSAREF_error_init = 1;
    }
}
