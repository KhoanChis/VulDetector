void ERR_free_strings(void)
{
    err_fns_check();
    ERRFN(err_del) ();
}
