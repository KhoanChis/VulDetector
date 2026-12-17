static void ERR_unload_NURON_strings(void)
{
    if (NURON_error_init == 0) {
#ifndef OPENSSL_NO_ERR
        ERR_unload_strings(NURON_lib_error_code, NURON_str_functs);
        ERR_unload_strings(NURON_lib_error_code, NURON_str_reasons);
#endif

#ifdef NURON_LIB_NAME
        ERR_unload_strings(0, NURON_lib_name);
#endif
        NURON_error_init = 1;
    }
}
