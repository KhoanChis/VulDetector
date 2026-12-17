void COMP_zlib_cleanup(void)
{
#ifdef ZLIB_SHARED
    if (zlib_dso)
        DSO_free(zlib_dso);
#endif
}
