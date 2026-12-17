static void mime_param_free(MIME_PARAM *param)
{
    if (param->param_name)
        OPENSSL_free(param->param_name);
    if (param->param_value)
        OPENSSL_free(param->param_value);
    OPENSSL_free(param);
}
