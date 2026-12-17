static void ERR_unload_CL_strings(void)
{
    if (CL_error_init == 0) {
#ifndef OPENSSL_NO_ERR
        ERR_unload_strings(CL_lib_error_code, CL_str_functs);
        ERR_unload_strings(CL_lib_error_code, CL_str_reasons);
#endif

#ifdef CL_LIB_NAME
        ERR_unload_strings(0, CL_lib_name);
#endif
        CL_error_init = 1;
    }
}
