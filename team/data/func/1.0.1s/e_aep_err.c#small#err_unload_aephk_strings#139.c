static void ERR_unload_AEPHK_strings(void)
{
    if (AEPHK_error_init == 0) {
#ifndef OPENSSL_NO_ERR
        ERR_unload_strings(AEPHK_lib_error_code, AEPHK_str_functs);
        ERR_unload_strings(AEPHK_lib_error_code, AEPHK_str_reasons);
#endif

#ifdef AEPHK_LIB_NAME
        ERR_unload_strings(0, AEPHK_lib_name);
#endif
        AEPHK_error_init = 1;
    }
}
