unsigned long BIO_number_read(BIO *bio)
{
    if (bio)
        return bio->num_read;
    return 0;
}
