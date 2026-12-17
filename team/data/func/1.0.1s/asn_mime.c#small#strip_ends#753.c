static char *strip_ends(char *name)
{
    return strip_end(strip_start(name));
}
