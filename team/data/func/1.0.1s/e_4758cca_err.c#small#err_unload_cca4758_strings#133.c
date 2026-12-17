static void ERR_unload_CCA4758_strings(void)
{
    if (CCA4758_error_init == 0) {
#ifndef OPENSSL_NO_ERR
        ERR_unload_strings(CCA4758_lib_error_code, CCA4758_str_functs);
        ERR_unload_strings(CCA4758_lib_error_code, CCA4758_str_reasons);
#endif

#ifdef CCA4758_LIB_NAME
        ERR_unload_strings(0, CCA4758_lib_name);
#endif
        CCA4758_error_init = 1;
    }
}
