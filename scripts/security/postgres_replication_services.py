"""Disposable PostgreSQL streaming fixtures shared by promotion rehearsals."""
import secrets
import subprocess
import time


class StreamingPostgres:
    def __init__(self):
        self.image = "postgres:16-alpine"
        self.network = "citadel-ha-" + secrets.token_hex(6)
        self.password = secrets.token_hex(32)
        self.nodes = []
        self.created = False

    def docker(self, *arguments, input=None):
        return subprocess.check_output(["docker", *arguments], input=input, stderr=subprocess.PIPE,
                                       text=True, timeout=75).strip()

    def sql(self, node, statement):
        return self.docker("exec", "-i", "-e", "PGPASSWORD=" + self.password, node,
                           "psql", "-h", "127.0.0.1", "-U", "postgres", "-At",
                           "-v", "ON_ERROR_STOP=1", input=statement)

    def wait(self, predicate, description):
        deadline = time.monotonic() + 55
        while time.monotonic() < deadline:
            try:
                if predicate():
                    return
            except subprocess.CalledProcessError:
                pass
            time.sleep(.2)
        raise RuntimeError(description)

    def create(self):
        self.docker("network", "create", self.network)
        self.created = True

    def start(self, label, source=None, application="citadel_standby"):
        name = self.network + "-" + label
        arguments = ["run", "-d", "--name", name, "--network", self.network,
                     "--memory", "256m", "--volume", "/pg", "-e", "PGDATA=/pg/data",
                     "-e", "POSTGRES_PASSWORD=" + self.password, "-p", "127.0.0.1::5432"]
        if source:
            arguments += ["-e", "PGPASSWORD=" + self.password, "-e", "PRIMARY=" + source,
                          "-e", "REPLICATION_APPLICATION=" + application,
                          "--entrypoint", "sh", self.image, "-ec",
                          'mkdir -p /pg/data; chown postgres:postgres /pg/data; chmod 0700 /pg/data; '
                          'if [ ! -s /pg/data/PG_VERSION ]; then '
                          'su-exec postgres pg_basebackup -D /pg/data -R -X stream '
                          '-d "host=$PRIMARY user=postgres application_name=$REPLICATION_APPLICATION"; fi; '
                          'exec su-exec postgres postgres -D /pg/data -c listen_addresses=*']
        else:
            arguments += [self.image]
        self.docker(*arguments)
        self.nodes.append(name)
        self.wait(lambda: self.sql(name, "SELECT 1") == "1", "PostgreSQL TCP readiness " + label)
        return name

    def permit_replication(self, node):
        self.docker("exec", node, "sh", "-ec",
                    'echo "host replication postgres all scram-sha-256" >> "$PGDATA/pg_hba.conf"')
        self.sql(node, "SELECT pg_reload_conf()")

    def synchronize(self, primary, standby):
        self.sql(primary, "ALTER SYSTEM SET synchronous_standby_names='FIRST 1 (citadel_standby)'")
        self.sql(primary, "SELECT pg_reload_conf()")
        self.wait(lambda: self.sql(primary, "SELECT count(*) FROM pg_stat_replication WHERE sync_state='sync' AND state='streaming'") == "1",
                  "synchronous standby unavailable")
        if self.sql(standby, "SELECT pg_is_in_recovery()") != "t":
            raise RuntimeError("expected standby recovery before handover")

    def connect(self, node, user="postgres"):
        port = self.docker("port", node, "5432/tcp").split(":")[-1]
        return f"host=127.0.0.1 port={port} user={user} password={self.password} dbname=postgres"

    def close(self):
        removed = {}
        for node in reversed(self.nodes):
            removed[node] = subprocess.run(["docker", "rm", "-fv", node], capture_output=True).returncode == 0
        network_removed = not self.created or subprocess.run(["docker", "network", "rm", self.network], capture_output=True).returncode == 0
        return dict(removed_containers=removed, removed_network=network_removed)
