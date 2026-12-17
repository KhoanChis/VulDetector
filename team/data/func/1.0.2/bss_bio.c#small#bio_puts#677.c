static int bio_puts(BIO *bio, const char *str)
{
    return bio_write(bio, str, strlen(str));
}
