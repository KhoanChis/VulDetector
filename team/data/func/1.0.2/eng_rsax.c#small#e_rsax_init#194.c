static int e_rsax_init(ENGINE *e)
{
# ifndef OPENSSL_NO_RSA
    if (rsax_ex_data_idx == -1)
        rsax_ex_data_idx = RSA_get_ex_new_index(0, NULL, NULL, NULL, NULL);
# endif
    if (rsax_ex_data_idx == -1)
        return 0;
    return 1;
}
