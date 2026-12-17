static void ERR_unload_IBMCA_strings(void)
{
    if (IBMCA_error_init == 0) {
#ifndef OPENSSL_NO_ERR
        ERR_unload_strings(IBMCA_lib_error_code, IBMCA_str_functs);
        ERR_unload_strings(IBMCA_lib_error_code, IBMCA_str_reasons);
#endif

#ifdef IBMCA_LIB_NAME
        ERR_unload_strings(0, IBMCA_lib_name);
#endif
        IBMCA_error_init = 1;
    }
}
