static void list_md(BIO *out)
{
    EVP_MD_do_all_sorted(list_md_fn, out);
}
