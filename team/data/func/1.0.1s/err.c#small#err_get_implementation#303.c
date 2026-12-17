const ERR_FNS *ERR_get_implementation(void)
{
    err_fns_check();
    return err_fns;
}
