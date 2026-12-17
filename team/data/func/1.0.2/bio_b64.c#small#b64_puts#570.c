static int b64_puts(BIO *b, const char *str)
{
    return b64_write(b, str, strlen(str));
}
