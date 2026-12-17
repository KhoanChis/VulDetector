int raw_write_stdout(const void *buf, int siz)
{
    return write(fileno(stdout), buf, siz);
}
