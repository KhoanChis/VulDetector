int RAND_egd(const char *path)
{
    return (RAND_egd_bytes(path, 255));
}
