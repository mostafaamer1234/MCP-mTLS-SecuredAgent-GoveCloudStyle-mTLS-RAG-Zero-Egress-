# Certificate lifecycle and revocation

## Issuance
Workload certificates are issued by a private certificate authority after the workload proves who it is, for example through its IAM role or an attested instance identity. The certificate subject names the workload, and a SPIFFE URI in the subject alternative name gives it a stable identity across hosts.

## Short-lived certificates
Certificates that expire after hours or a few days limit how long a stolen private key remains useful. Short lifetimes require automated renewal, which is why issuance is automated through the CA's API rather than done by hand.

## Revocation
When a key is compromised before it expires, the certificate is revoked. Servers learn about revocation from a certificate revocation list (CRL) or an OCSP responder. Without revocation checking, a server keeps accepting a compromised certificate until it expires.

## Trust stores
A server that verifies client certificates holds a trust store: the CA certificates it accepts. API Gateway reads its mutual TLS trust store from an S3 object, so rotating the CA means uploading a new bundle and updating the trust store version.
