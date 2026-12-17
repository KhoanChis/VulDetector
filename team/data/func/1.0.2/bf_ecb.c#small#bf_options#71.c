const char *BF_options(void)
{
#ifdef BF_PTR
    return ("blowfish(ptr)");
#elif defined(BF_PTR2)
    return ("blowfish(ptr2)");
#else
    return ("blowfish(idx)");
#endif
}
