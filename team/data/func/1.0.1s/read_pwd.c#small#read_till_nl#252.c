static void read_till_nl(FILE *in)
{
# define SIZE 4
    char buf[SIZE + 1];

    do {
        fgets(buf, SIZE, in);
    } while (strchr(buf, '\n') == NULL);
}
