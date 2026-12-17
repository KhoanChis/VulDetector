unsigned long BIO_number_written(BIO *bio)
{
    if (bio)
        return bio->num_write;
    return 0;
}
