static void ERR_unload_SUREWARE_strings(void)
{
    if (SUREWARE_error_init == 0) {
#ifndef OPENSSL_NO_ERR
        ERR_unload_strings(SUREWARE_lib_error_code, SUREWARE_str_functs);
        ERR_unload_strings(SUREWARE_lib_error_code, SUREWARE_str_reasons);
#endif

#ifdef SUREWARE_LIB_NAME
        ERR_unload_strings(0, SUREWARE_lib_name);
#endif
        SUREWARE_error_init = 1;
    }
}
