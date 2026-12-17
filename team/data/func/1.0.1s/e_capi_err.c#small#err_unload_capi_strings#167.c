static void ERR_unload_CAPI_strings(void)
{
    if (CAPI_error_init == 0) {
#ifndef OPENSSL_NO_ERR
        ERR_unload_strings(CAPI_lib_error_code, CAPI_str_functs);
        ERR_unload_strings(CAPI_lib_error_code, CAPI_str_reasons);
#endif

#ifdef CAPI_LIB_NAME
        ERR_unload_strings(0, CAPI_lib_name);
#endif
        CAPI_error_init = 1;
    }
}
