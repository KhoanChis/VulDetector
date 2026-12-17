static void ERR_unload_CSWIFT_strings(void)
{
    if (CSWIFT_error_init == 0) {
#ifndef OPENSSL_NO_ERR
        ERR_unload_strings(CSWIFT_lib_error_code, CSWIFT_str_functs);
        ERR_unload_strings(CSWIFT_lib_error_code, CSWIFT_str_reasons);
#endif

#ifdef CSWIFT_LIB_NAME
        ERR_unload_strings(0, CSWIFT_lib_name);
#endif
        CSWIFT_error_init = 1;
    }
}
