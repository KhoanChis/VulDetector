static void ERR_load_CL_strings(void)
{
    if (CL_lib_error_code == 0)
        CL_lib_error_code = ERR_get_next_error_library();

    if (CL_error_init) {
        CL_error_init = 0;
#ifndef OPENSSL_NO_ERR
        ERR_load_strings(CL_lib_error_code, CL_str_functs);
        ERR_load_strings(CL_lib_error_code, CL_str_reasons);
#endif

#ifdef CL_LIB_NAME
        CL_lib_name->error = ERR_PACK(CL_lib_error_code, 0, 0);
        ERR_load_strings(0, CL_lib_name);
#endif
    }
}
