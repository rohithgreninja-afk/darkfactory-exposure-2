# Run Exposure stage 2

From the result repository root, build and start the service with Docker.

```sh
docker build -t exposure-stage-2 stage-2
docker run -d --name exposure-stage-2 -e PORT=8080 -p 8080:8080 exposure-stage-2
curl http://localhost:8080/health
```

The health endpoint returns HTTP 200 once the service can read its database. The database is stored under `/data` in the container and survives a restart of that container. To keep it across container replacement, mount a volume at `/data`.

Initialize the test fleet with `POST /_test/reset`. Subsequent API requests use the bearer tokens supplied in that reset. Mutation requests also require an `Idempotency-Key` header.

To migrate an existing fleet, send its stage 1 export to `POST /_test/import`. Stage 1 packages appear in the plain ecosystem, and completed requests replay their original responses.

Open [the dashboard](http://localhost:8080/dashboard) and enter the fleet's ops token. The dashboard loads all assets from the service.
