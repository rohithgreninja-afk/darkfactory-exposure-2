# Run Exposure stage 1

From the result repository root, build and start the service with Docker.

```sh
docker build -t exposure-stage-1 stage-1
docker run -d --name exposure-stage-1 -e PORT=8080 -p 8080:8080 exposure-stage-1
curl http://localhost:8080/health
```

The health endpoint returns HTTP 200 once the service can read its database. The database is stored under `/data` in the container and survives a restart of that container. To keep it across container replacement, mount a volume at `/data`.

Initialize the test fleet with `POST /_test/reset`. Subsequent API requests use the bearer tokens supplied in that reset. Mutation requests also require an `Idempotency-Key` header.
