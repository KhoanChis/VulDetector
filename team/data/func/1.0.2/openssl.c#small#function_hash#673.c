static unsigned long MS_CALLBACK function_hash(const FUNCTION * a)
{
    return lh_strhash(a->name);
}
