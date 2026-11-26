# Upgrading the jobs database across a PostgreSQL major

The fleet's `db` service pins an exact image in `docker/fleet-compose.yml`. Renovate proposes major
bumps there like any other image, and CI copies the file into the gitops repo, from which Portainer
deploys. What CI cannot do is migrate the data directory — **PostgreSQL refuses to start on a data
directory written by an older major**:

```
FATAL:  database files are incompatible with server
DETAIL: The data directory was initialized by PostgreSQL version 17, which is not compatible
        with this version 18.
```

So a major bump that is merged and deployed leaves the database container in a restart loop, and
the API without a job store, until someone does the two steps below. Neither is automatic and
neither should be: dropping a data directory is not something a pipeline gets to decide.

## 18 in particular: the mount path moved

Going to 18 needs one compose change beyond the image tag. The 18+ images keep their data in a
major-version subdirectory (`/var/lib/postgresql/18/docker`) and **refuse to start when they find a
mount at the old `/var/lib/postgresql/data`** — even an empty one, which they report as an
`unused mount/volume`. See docker-library/postgres#1259. So the volume is mounted one level up:

```yaml
volumes:
  - autopsy-pgdata:/var/lib/postgresql      # NOT .../postgresql/data
```

A digest-pinned image bump cannot carry that change, which is why the deploy came up in a restart
loop with a perfectly good (and empty) volume attached.

## Before merging the bump

Take the dump while the OLD server is still running:

```bash
docker exec vmctl-autopsy-db-1 pg_dumpall -U autopsy > ~/vmctl/backups/autopsy-pg<old>-$(date +%Y%m%d-%H%M).sql
```

`pg_dumpall` (not `pg_dump`) so roles come along. Check the file has the `COPY public.jobs` /
`job_events` / `job_messages` sections before continuing — an empty dump next to a dropped volume is
how a job history disappears.

## After the deploy lands

The new container will be failing. Give it an empty directory to initialise and put the data back:

```bash
docker stop vmctl-autopsy-db-1
docker volume rm vmctl-autopsy_autopsy-pgdata
docker start vmctl-autopsy-db-1          # initdb runs; wait for "ready to accept connections"
docker exec -i vmctl-autopsy-db-1 psql -U autopsy -d postgres < ~/vmctl/backups/autopsy-pg<old>-<stamp>.sql
```

### The restore does not finish in one pass

`pg_dumpall` writes the tables alphabetically, so `job_events` and `job_messages` are restored
BEFORE the `jobs` rows they reference, and every one of them is rejected by the foreign key:

```
ERROR:  insert or update on table "job_events" violates foreign key constraint "job_events_job_id_fkey"
```

psql keeps going, `jobs` loads fine afterwards, and the restore exits 0 — so this is silent unless
you count rows. Reload the two child tables once `jobs` is populated:

```bash
# pull just one table's COPY block out of the dump and pipe it back in
awk '/^COPY public.job_events /{f=1} f{print} f&&/^\\\.$/{exit}' <dump>.sql \
  | docker exec -i vmctl-autopsy-db-1 psql -U autopsy -d autopsy
# same for job_messages
```

Also expect a batch of harmless `already exists` errors for the role, the database, the tables and
their constraints: the application creates its own schema on first start, so the restore is only
there for the data.

Then verify, rather than assuming:

```bash
docker exec vmctl-autopsy-db-1 psql -U autopsy -d autopsy -tAc "select version()"
docker exec vmctl-autopsy-db-1 psql -U autopsy -d autopsy -tAc "select count(*) from jobs"
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8100/health
```

## Why not pg_upgrade

`pg_upgrade` needs both major versions' binaries in one place; the alpine images carry exactly one.
For a job store measured in megabytes, dump-and-restore is faster than building an image that has
both, and it produces a file worth keeping. If this database ever grows to where the restore time
matters, that trade flips.
