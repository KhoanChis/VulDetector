int FIPS_mode(void)
{
    OPENSSL_init();
#ifdef OPENSSL_FIPS
    return FIPS_module_mode();
#else
    return 0;
#endif
}
