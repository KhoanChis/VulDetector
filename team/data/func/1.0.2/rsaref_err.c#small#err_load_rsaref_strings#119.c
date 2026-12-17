static void ERR_load_RSAREF_strings(void)
{
    if (RSAREF_lib_error_code == 0)
        RSAREF_lib_error_code = ERR_get_next_error_library();

    if (RSAREF_error_init) {
        RSAREF_error_init = 0;
#ifndef OPENSSL_NO_ERR
        ERR_load_strings(RSAREF_lib_error_code, RSAREF_str_functs);
        ERR_load_strings(RSAREF_lib_error_code, RSAREF_str_reasons);
#endif

#ifdef RSAREF_LIB_NAME
        RSAREF_lib_name->error = ERR_PACK(RSAREF_lib_error_code, 0, 0);
        ERR_load_strings(0, RSAREF_lib_name);
#endif
    }
}
