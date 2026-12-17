static void ERR_unload_ATALLA_strings(void)
{
    if (ATALLA_error_init == 0) {
#ifndef OPENSSL_NO_ERR
        ERR_unload_strings(ATALLA_lib_error_code, ATALLA_str_functs);
        ERR_unload_strings(ATALLA_lib_error_code, ATALLA_str_reasons);
#endif

#ifdef ATALLA_LIB_NAME
        ERR_unload_strings(0, ATALLA_lib_name);
#endif
        ATALLA_error_init = 1;
    }
}
