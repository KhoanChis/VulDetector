static void ERR_unload_ZENCOD_strings(void)
{
    if (ZENCOD_error_init == 0) {
#ifndef OPENSSL_NO_ERR
        ERR_unload_strings(ZENCOD_lib_error_code, ZENCOD_str_functs);
        ERR_unload_strings(ZENCOD_lib_error_code, ZENCOD_str_reasons);
#endif

#ifdef ZENCOD_LIB_NAME
        ERR_unload_strings(0, ZENCOD_lib_name);
#endif
        ZENCOD_error_init = 1;
    }
}
