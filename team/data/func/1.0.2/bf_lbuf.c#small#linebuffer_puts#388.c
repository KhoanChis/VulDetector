static int linebuffer_puts(BIO *b, const char *str)
{
    return (linebuffer_write(b, str, strlen(str)));
}
