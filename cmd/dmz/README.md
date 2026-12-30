# DMZ startup in Hanzo Cloud

A cold fabric session needs an IAM token before it can open a circuit to
`ingress.zt`. Sending that grant through the public tunnel can make startup
depend on the same session it is opening.

Both `dmz run` and `dmz tunnel ... run` support a dedicated in-cluster grant.
Set `IAM_TOKEN_URL` to exactly
`zap+pq://cloud.hanzo.svc.cluster.local:9653/v1/iam/oauth/token` on a build
that includes the bootstrap provider. An unset token URL leaves fabric's
existing configuration in effect.

The provider uses the deployment's existing IAM client credentials and
projected Pure-PQ mesh bundle. It pins the mesh server name, requires mutual
TLS 1.3 with ML-KEM-1024 and ML-DSA, and sends one client credentials POST on
the Cloud `zap-stream/1` listener. The logical IAM host remains `hanzo.ai`.
The connection does not use a proxy or ZT session. It cannot forward tunnel
requests, follow redirects, or switch to a public or plaintext endpoint.
Every tunnel origin still requires ZT.

## Origin checks

With `DMZ_ORIGIN=zt://ingress`, `dmz check` uses the same IAM bootstrap as
`dmz run` and verifies the API readiness response over the fabric before
tunnel registration. It exits after one check and needs no tunnel credential.

On a running tunnel, `GET /ready?origin=1` checks the current ingress rules
with a three-second deadline. Success requires a connected tunnel and an
HTTP 200 JSON response from `api.hanzo.ai/readyz` with `status` equal to
`ok`. The check returns 503 on failure or while another check is in progress.
Both checks require a healthy fabric after the request. Plain `/ready`
reports current connections and recent dial outcomes without contacting Cloud.

## Rollout

1. Check that the Cloud Service selects ready pods on TCP 9653 and the DMZ
   pods mount the mesh certificate, key and CA. The bootstrap requires egress
   from the DMZ instance to the Cloud instance on that port. NetworkPolicy
   cannot narrow access to one route. Review this scope separately.
2. Stage one new replica with the verified image digest and the exact token
   URL together. Keep the previous replicas serving. A failed three-second
   grant stops startup before the tunnel accepts traffic.
3. Check the tunnel readiness endpoint and public status page and API. Stop
   the rollout on a failure. Restore the last known good image and its
   environment together before removing any required egress grant.

A successful preflight token is reused for the initial fabric session. An
invalidated session gets a fresh grant. Each grant reloads the projected
mesh bundle. OAuth response bodies and credentials never appear in startup
errors.
