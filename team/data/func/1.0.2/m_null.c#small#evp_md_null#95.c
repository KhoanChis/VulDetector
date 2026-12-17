const EVP_MD *EVP_md_null(void)
{
    return (&null_md);
}
