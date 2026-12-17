void EVP_add_alg_module(void)
{
    CONF_module_add("alg_section", alg_module_init, 0);
}
