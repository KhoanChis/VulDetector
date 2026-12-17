static void ERR_unload_UBSEC_strings(void)
{
    if (UBSEC_error_init == 0) {
#ifndef OPENSSL_NO_ERR
        ERR_unload_strings(UBSEC_lib_error_code, UBSEC_str_functs);
        ERR_unload_strings(UBSEC_lib_error_code, UBSEC_str_reasons);
#endif

#ifdef UBSEC_LIB_NAME
        ERR_unload_strings(0, UBSEC_lib_name);
#endif
        UBSEC_error_init = 1;
    }
}
