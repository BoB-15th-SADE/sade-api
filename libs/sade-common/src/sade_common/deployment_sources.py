"""Read the deployment repository explicitly associated with a code repository."""


def lookup(conn, source_id, repo):
    return conn.execute("""SELECT deployment_source_id, deployment_repo FROM ops.code_deployment_source
        WHERE source_id=%s AND source_repo=%s""", (source_id, repo.lower())).fetchone()
