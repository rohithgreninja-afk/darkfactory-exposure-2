# Run Exposure stage 3

From the result repository root, build and start the service with Docker.

```sh
docker build -t exposure-stage-3 stage-3
docker run -d --name exposure-stage-3 -e PORT=8080 -p 8080:8080 exposure-stage-3
curl http://localhost:8080/health
```

The health endpoint returns HTTP 200 once the service can read its database. The database is stored under `/data` in the container and survives a restart of that container. To keep it across container replacement, mount a volume at `/data`.

Initialize the test fleet with `POST /_test/reset`. Subsequent API requests use the bearer tokens supplied in that reset. Mutation requests also require an `Idempotency-Key` header.

To migrate an existing fleet, send its stage 1 or stage 2 export to `POST /_test/import`. Completed requests replay their original responses. For an imported stage 2 fleet, historical reads start at the day recorded in the export.

Pass `as_of=<day>` to the deployment, exposure, or summary read endpoint to inspect the fleet at the end of that day.

Open [the dashboard](http://localhost:8080/dashboard) and enter the fleet's ops token. The dashboard loads all assets from the service.
