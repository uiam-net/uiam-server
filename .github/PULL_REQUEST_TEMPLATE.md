# Summary

<!-- What does this PR change and why? One or two sentences. -->

## Type

- [ ] feat (new capability)
- [ ] fix (bug fix)
- [ ] refactor
- [ ] docs
- [ ] chore / build
- [ ] test

## Checklist

- [ ] `./gradlew test` passes locally
- [ ] New behavior has tests
- [ ] Persistence-related changes work on **both MySQL and PostgreSQL**
      (Liquibase, jOOQ queries, handwritten SQL)
- [ ] HTTP contracts expose **uuid only** (no snowflake `Long` ids in Resp/Result,
      paths, or query/body params) — `UuidOnlyRespContractTest` stays green
- [ ] Tenant/space isolation not weakened (`tenant_id` / `space_id` filters intact)
- [ ] Wire fixtures regenerated if consumer-facing contracts changed
      (`-Duiam.contract.update=true`, diff included in PR)
- [ ] Docs updated when conventions/architecture change

## DCO

By committing here you agree that your contribution is made under the
Apache-2.0 license, and you certify the Developer Certificate of Origin.
Ensure commits carry the sign-off (`git commit -s`):

```
Signed-off-by: Your Name <you@example.com>
```
