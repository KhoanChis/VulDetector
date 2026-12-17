static void xsyslog(BIO *bp, int priority, const char *string)
{
    syslog(priority, "%s", string);
}
