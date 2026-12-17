static void ERR_load_ZENCOD_strings(void)
{
    if (ZENCOD_lib_error_code == 0)
        ZENCOD_lib_error_code = ERR_get_next_error_library();

    if (ZENCOD_error_init) {
        ZENCOD_error_init = 0;
#ifndef OPENSSL_NO_ERR
        ERR_load_strings(ZENCOD_lib_error_code, ZENCOD_str_functs);
        ERR_load_strings(ZENCOD_lib_error_code, ZENCOD_str_reasons);
#endif

#ifdef ZENCOD_LIB_NAME
        ZENCOD_lib_name->error = ERR_PACK(ZENCOD_lib_error_code, 0, 0);
        ERR_load_strings(0, ZENCOD_lib_name);
#endif
    }
}
