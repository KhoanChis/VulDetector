static void ERR_load_IBMCA_strings(void)
{
    if (IBMCA_lib_error_code == 0)
        IBMCA_lib_error_code = ERR_get_next_error_library();

    if (IBMCA_error_init) {
        IBMCA_error_init = 0;
#ifndef OPENSSL_NO_ERR
        ERR_load_strings(IBMCA_lib_error_code, IBMCA_str_functs);
        ERR_load_strings(IBMCA_lib_error_code, IBMCA_str_reasons);
#endif

#ifdef IBMCA_LIB_NAME
        IBMCA_lib_name->error = ERR_PACK(IBMCA_lib_error_code, 0, 0);
        ERR_load_strings(0, IBMCA_lib_name);
#endif
    }
}
