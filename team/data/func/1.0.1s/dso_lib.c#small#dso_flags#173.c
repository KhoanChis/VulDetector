int DSO_flags(DSO *dso)
{
    return ((dso == NULL) ? 0 : dso->flags);
}
