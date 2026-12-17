const char *RC4_options(void)
{
#ifdef RC4_INDEX
    if (sizeof(RC4_INT) == 1)
        return ("rc4(idx,char)");
    else
        return ("rc4(idx,int)");
#else
    if (sizeof(RC4_INT) == 1)
        return ("rc4(ptr,char)");
    else
        return ("rc4(ptr,int)");
#endif
}
