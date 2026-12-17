static void ERR_unload_GMP_strings(void)
{
    if (GMP_error_init == 0) {
#ifndef OPENSSL_NO_ERR
        ERR_unload_strings(GMP_lib_error_code, GMP_str_functs);
        ERR_unload_strings(GMP_lib_error_code, GMP_str_reasons);
#endif

#ifdef GMP_LIB_NAME
        ERR_unload_strings(0, GMP_lib_name);
#endif
        GMP_error_init = 1;
    }
}
