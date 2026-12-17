static int no_check(const X509_PURPOSE *xp, const X509 *x, int ca)
{
    return 1;
}
