void pqueue_free(pqueue_s *pq)
{
    if (pq == NULL)
        return;

    OPENSSL_free(pq);
}
