main()
{
    LHASH *conf;
    long l;

    conf = CONF_load(NULL, "../../apps/openssl.cnf", &l);
    if (conf == NULL) {
        fprintf(stderr, "error loading config, line %ld\n", l);
        exit(1);
    }

    lh_doall(conf, LHASH_DOALL_FN(print_conf));
}
