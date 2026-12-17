static void *default_malloc_ex(size_t num, const char *file, int line)
{
    return malloc_func(num);
}
