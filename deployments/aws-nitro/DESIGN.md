# Web3Signer with an AWS Nitro Enclave signer: design and security

This page explains what the [deployment guide](README.md) sets up and why. You do not need it to
follow the guide.

## What it protects and what it does not

What you get:

| Guarantee | How |
|---|---|
| Nobody on the EC2 instance can read the keys, not even root | The instance only ever holds the keys encrypted. The enclave has no network and no call that returns key material. |
| Only the enclave image you approved can open the keys | KMS hands out the key that opens your keys only to an enclave that proves, with a document signed by AWS, that it runs the image named in the KMS key policy. The answer is encrypted to a key that exists only inside that enclave. |
| An enclave started in debug mode gets nothing | Debug mode makes the enclave report a measurement of all zeros, which the key policy does not accept. |
| Only one instance can open the keys | The key policy also names the instance id (PCR4). A second instance started from the same image, for example a replacement with its own slashing database, gets nothing until the policy is moved to it, so two instances never sign with the same keys. |
| Only Web3Signer can use the keys in the enclave | Every connection to the enclave is TLS with a client certificate. The bundle names Web3Signer's client certificate, and once the enclave has installed it, the enclave admits no connection with any other certificate. That holds for a client certificate sealed as the trust certificate; a CA sealed instead admits every client certificate it issued ([how](#the-connection-to-the-enclave)). Web3Signer signs only through the enclave key that the enclave's attestation document carries. |

What you do not get:

- **Slashing protection still rests on Web3Signer.** Root on the instance can read Web3Signer's
  client certificate and its key, and with them ask the enclave for signatures under eth2 domains,
  slashable blocks and attestations included. The enclave does not sign under any other domain.
  For message types other than blocks and attestations it signs the object root it is sent, so it
  fixes the domain but not what the root stands for. Protect the instance as you protect a
  Web3Signer host today.
- **Whoever can change the key policy can release the keys to another image.** Choose who holds
  `ADMIN_ARN` with that in mind.
- **The approved image is only as trustworthy as whoever built it.** Images are not reproducible
  yet, so nobody can check a PCR0 against the source. Whoever builds the image could add code that
  hands out the keys and report its PCR0.
- **Every rebuild of the enclave image changes its measurement**, so the key policy must be
  updated before the new image can load keys.
- **Some requests do not work with enclave keys.** The enclave signs eth2 message types only, so
  `/api/v1/eth2/ext/sign` answers 400 for an enclave key. Commit-boost does not support enclave
  keys.

## How it works

```mermaid
flowchart LR
  VC[Validator client] -- "HTTPS, Web3Signer API" --> W3S
  subgraph PARENT["Parent EC2 instance: untrusted for key custody"]
    W3S["Web3Signer eth2<br/>HTTP, typed requests, slashing protection,<br/>provisions the enclave"]
  end
  subgraph ENC["Nitro Enclave: measured image, no network"]
    SIG["Enclave signer, Java 25<br/>key table, blst through FFM"]
  end
  W3S -- "vsock 16:5000, TLS<br/>STATUS, GET_PUBLIC_KEYS, typed signing requests<br/>GET_EVIDENCE, UNWRAP_DEK, LOAD_TRUST, LOAD_KEYS" --> SIG
  W3S -- "kms:Decrypt with Recipient" --> KMS[(AWS KMS)]
  W3S -- "JDBC, TLS" --> DB[(PostgreSQL)]
```

- **Enclave image (EIF)**: the file `nitro-cli` builds from a Docker image and starts as an enclave.
- **PCR0**: the measurement (a SHA-384 hash) of an enclave image. Any change to the image gives
  another.
- **PCR4**: a measurement of the parent instance's id.
- **Attestation document**: a document signed by the Nitro hypervisor that states the enclave's
  PCRs and carries a public key generated inside it. KMS reads it.
- **Data key**: a random AES key that encrypts your BLS keys. KMS wraps it under the KMS key, and
  the bundle keeps the wrapped copy.
- **Bundle**: the file with your encrypted BLS keys, the wrapped data key and the trust
  certificate.
- **Trust certificate**: the certificate that names who may use the keys: Web3Signer's client
  certificate, or a CA that issues it.

Sealing runs once, on your own machine. Provisioning runs after every enclave start, and Web3Signer
does it: it asks the enclave for its status every 5 s, and when the enclave runs a boot it has not
provisioned, it has the enclave prove its image to KMS, KMS releases the data key to the enclave,
and Web3Signer loads the bundle. It then asks the enclave for its public keys and sends it a typed
signing request per message, checking slashing protection as today. The enclave computes the
signing root itself, from the block header or attestation data, or for other message types from
the object root and type, and checks it against the one Web3Signer sent. It signs only when they
match.

`run-enclave.sh` and `web3signer-enclave.service` only start the enclave and start it again when it
stops. They never touch the bundle, KMS or a client certificate, so the enclave unit needs no
keystore and no Java: everything that holds a credential runs in Web3Signer, as user `web3signer`,
with the instance role.

Where each secret exists:

| Item | Machine that seals | Parent instance | Enclave |
|---|---|---|---|
| BLS secret keys | In memory, during sealing only | Encrypted, in the bundle | Plaintext, in memory |
| Data key | In memory, during sealing only | Wrapped by KMS, then encrypted to the enclave | Plaintext, in memory, from provisioning until its last key batch is loaded |
| AWS credentials | Your own | The instance role | None |
| Web3Signer's TLS client key | None, only its certificate | In `/etc/web3signer/enclave-client.p12`, readable by `web3signer` | None |
| The enclave's TLS key | None | Its public key, in Web3Signer's memory | Plaintext, in memory, new at every start |

## The connection to the enclave

Web3Signer reaches the enclave over vsock, and every connection is TLS 1.3 with a client
certificate. One check runs in each direction.

**Which enclave Web3Signer talks to.** The enclave makes a new TLS key at every start, in a
self-signed X.509 v3 certificate, and puts its public key into its attestation document, together
with a nonce that Web3Signer sends. Before it asks KMS for the data key, Web3Signer checks that the
document carries its nonce and the key of its own TLS connection; KMS then checks the document
before it releases the data key to the enclave. Web3Signer keeps that key in memory and its signing
connections accept no other, so after an enclave restart they connect only once Web3Signer has
provisioned the new enclave. Its health check asks for the status over such a connection too. The
status requests of its monitor, and `web3signer enclave status`, accept any enclave key: a false
answer can only start a provisioning, which checks the evidence, or hold one back. So
`enclave status` can succeed while the health check is DOWN. A Web3Signer restart provisions once
more to learn the key again: one KMS release, and every key counts as a duplicate.

**Who may use the keys.** The bundle carries a trust certificate, authenticated under the data
key, so only whoever sealed the bundle chose it.

- Before a trust certificate is installed, the enclave admits any client certificate, but such a
  connection may only ask for the status, the evidence, unwrap the data key and hand over the trust
  certificate. It cannot sign, list or load keys.
- `LOAD_TRUST` installs the trust certificate only if its tag verifies under the data key that the
  same connection unwrapped, it is valid, and it accepts that connection's own client certificate.
  That check is the one a handshake against the trust certificate makes, so the installing
  connection becomes trusted and Web3Signer loads the keys on it. Before it answers, the enclave
  closes every other connection accepted before the install, so from then on only trusted
  connections are open.
- From then on the TLS handshake admits only a client chain that the trust certificate accepts,
  checked when the connection opens. The enclave decides as a JDK TLS server with the trust
  certificate as its only trusted certificate would, and adds that the trust certificate must be
  valid:
  - the trust certificate itself, whatever its extensions: a self-signed client certificate works
    as its own trust certificate, also one marked `CA:TRUE` as `openssl req -x509` makes it;
  - for a CA certificate, a client certificate that it issued, directly or through intermediate
    CAs the client presents in its chain, valid, and whose key usage and extended key usage, if
    it has them, allow TLS client authentication (`digitalSignature`, `clientAuth`). A CA whose
    key usage does not allow `keyCertSign` accepts only itself.

  So a CA admits more than the certificates made for Web3Signer: every valid certificate that it,
  or a CA it issued, has issued, unless an extended key usage leaves out TLS client
  authentication. That includes certificates without an extended key usage and CA certificates,
  each with its own key. Seal only a CA that issues Web3Signer's client certificates and nothing
  else.

  The enclave sends no session tickets, and checks the client chain against the installed trust
  certificate once more when it starts serving a trusted connection, since a resumed TLS session
  would skip the handshake's check.

Validity is checked against the enclave's clock when a connection opens and when the trust
certificate is installed; a connection that is already open keeps working past an expiry until it
closes. An enclave keeps the first trust certificate it installs until it stops; a bundle with
another one is refused with `TRUST_REJECTED`.

There is no revocation, and sealing the keys again for a new certificate does not stop the old one.
KMS releases every bundle sealed under the KMS key, and after any restart of the enclave, whoever
provisions it first chooses the trust certificate. Someone with an old client key, the bundle
sealed for it and access to the instance can provision that bundle and use the keys with the old
certificate until it expires. To stop a certificate at once, seal the keys under a new KMS key for a
new certificate and disable the old KMS key
([how](README.md#retire-a-client-certificate)). A CA keeps admitting every client certificate it
issued, directly or through an intermediate, until it or they expire: to stop one of them, do the
same with a new CA.

The guide makes one self-signed client certificate on the instance. With a CA of your own instead,
used for nothing else, Web3Signer's certificate can be replaced without sealing again: seal the CA
certificate with `--trust-certificate-file`, and issue Web3Signer's certificate from it, for example
with `keytool -certreq` on the instance and
`keytool -gencert -ext EKU=clientAuth -ext KU=digitalSignature` where the CA key is kept.

**Data keys stay with their connection.** A connection holds at most one pending data key, from
`UNWRAP_DEK` until its `LOAD_TRUST`, and one checked data key, from a `LOAD_TRUST` that passes until
a new `GET_EVIDENCE` or the end of the connection. A refused or malformed `LOAD_TRUST` zeroes the
pending key. No data key outlives the connection that unwrapped it.

**A stuck enclave ends.** A request that runs longer than 30 s (5 min for loading keys) halts the
signer, as running out of memory or a failed accept loop does. The enclave then stops, the unit
starts a new one, and Web3Signer provisions it.

What it does not stop:

- Root on the instance can read Web3Signer's keystore and use the keys as Web3Signer does.
- Before a trust certificate is installed, any local process can reach the enclave. After an
  enclave restart, one that provisions a bundle of its own first, sealed for another certificate,
  blocks yours until the next restart: Web3Signer reports that the enclave does not accept its
  client certificate (or `TRUST_REJECTED`, when that other trust certificate happens to accept
  Web3Signer's). That is an outage, never use of your keys.
- `STATUS` answers every admitted connection: the number of keys, whether a trust certificate is
  installed, the boot id and the version are not secret.

## The key policy

`kms-key-policy.json.tmpl` has four statements and no statement that delegates to IAM, so only the
principals it names can use the key:

- `KeyAdministration` gives `ADMIN_ARN` the management actions, and no use of the key.
- `SealWithADataKey` lets `OPERATOR_ARN` create data keys with the encryption context
  `purpose=web3signer-enclave-bls-keys`. It cannot decrypt them later.
- `DecryptOnlyForTheMeasuredEnclave` lets `PARENT_ROLE_ARN` decrypt a data key only with that
  encryption context and only for an attestation document whose PCR0 and PCR4 equal the policy's.
  KMS then encrypts the answer to the enclave's own key.
- `NoGrantsExceptByTheKeyAdministrator` refuses `kms:CreateGrant` to everyone but `ADMIN_ARN`. A
  grant carries no attestation condition, so a principal that could create one could give itself
  `Decrypt` without an enclave, even if someone later adds a statement that lets IAM policies apply
  to the key.

`PARENT_ROLE_ARN` must never be `ADMIN_ARN` or `OPERATOR_ARN`: the instance could then change the
policy or seal keys itself.

`ADMIN_ARN` is the only principal that can ever change the policy. If that role is deleted or
recreated, a new role with the same name is a different principal, and nobody can change the
policy again without AWS Support. The next image rebuild or instance move then leaves you with no
keys until you seal them again under a new KMS key. A role from IAM Identity Center is a risk here:
it is recreated with a new suffix when all its assignments are removed
([reference](https://docs.aws.amazon.com/singlesignon/latest/userguide/referencingpermissionsets.html)).
In production, prefer a dedicated IAM role that you never delete.

PCR4 is the SHA-384 of 48 zero bytes followed by the instance id
([reference](https://docs.aws.amazon.com/enclaves/latest/user/set-up-attestation.html#pcr4)).

A key in another account than the instance also needs an IAM policy on the instance role that
allows `kms:Decrypt` on that key; neither policy is enough alone
([reference](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-modifying-external-accounts.html)).
Pass `seal` the key or alias ARN, not `alias/…`. This has not been tried with this deployment.

## Splitting the roles for production

The guide has one person do everything. In production, give each role its own identity:

| Role | Does | Needs | Cannot |
|---|---|---|---|
| Key administrator (`ADMIN_ARN`) | Creates the KMS key, writes its policy | In IAM: `kms:CreateKey` on `*`, `kms:CreateAlias` on `alias/w3s-enclave-*`, `kms:UpdateAlias` on it to [retire a client certificate](README.md#retire-a-client-certificate), `kms:TagResource` if tagging at creation. Everything else comes from the key policy | Use the key (unless it is also the operator) |
| Operator (`OPERATOR_ARN`) | Seals validator keys into a bundle | Nothing in IAM, within the key's account | Open a bundle later |
| Image builder | Builds the EIF from a reviewed tag, on a machine the key administrator trusts | `nitro-cli` and Docker | |
| Instance administrator | Runs the enclave and Web3Signer | The instance role (`PARENT_ROLE_ARN`), which needs nothing in IAM | Obtain the data key or a BLS key, as long as it does not build the image |

Seal on a machine you trust, never on the instance: while sealing, the BLS secrets and the
plaintext data key are in memory together. The key policy stops the instance role from creating
data keys, but not a person who logs in on the instance with their own credentials.

## Debugging with a debug enclave

A debug enclave has a console, which helps when the signer will not start. It reports a PCR0 of 96
zeros, so the key policy refuses it. To load keys into one, create a second KMS key whose policy
accepts that PCR0, and seal **throwaway keys only** under it: any debug enclave started by the
instance role can open them. Make `raw-keys.txt` as in step 4 of the guide.

```bash
policy "$(printf '0%.0s' {1..96})" "$INSTANCE_ID" > w3s-enclave-debug-policy.json    # policy: see step 3 of the guide
id=$(aws kms create-key --description "web3signer enclave signer: debug" \
       --policy file://w3s-enclave-debug-policy.json --query KeyMetadata.KeyId --output text)
aws kms create-alias --alias-name alias/w3s-enclave-debug --target-key-id "$id"
web3signer enclave seal --platform=aws-nitro --aws-region="$AWS_REGION" \
  --aws-kms-key-id=alias/w3s-enclave-debug --raw-keys-file=raw-keys.txt \
  --trust-certificate-file=enclave-client.pem --output=debug.bundle.json
```

Copy `debug.bundle.json` to your home directory on the instance. There, install it, stop the
services and start the debug enclave with its console:

```bash
sudo install -m 0640 -o root -g web3signer ~/debug.bundle.json /etc/web3signer/
sudo systemctl stop web3signer web3signer-enclave
nitro-cli run-enclave --enclave-name "$ENCLAVE_NAME" --eif-path "$EIF" \
  --cpu-count 2 --memory 1024 --enclave-cid 16 --debug-mode --attach-console
```

In a second terminal, load the throwaway keys:

```bash
sudo -u web3signer $W3S enclave provision --address=$ENCLAVE \
  --bundle=/etc/web3signer/debug.bundle.json "${ENCLAVE_TLS[@]}"
```

When you are done, stop the debug enclave yourself. The service runs as another user, so it cannot
stop your enclave and would fail to start its own:

```bash
nitro-cli terminate-enclave --enclave-name "$ENCLAVE_NAME"
sudo systemctl start web3signer-enclave web3signer
```

## Sizing

Measured on an `m5.xlarge` (Intel Xeon Platinum 8175M) with 10,000 keys in the enclave:

- An enclave with 2 vCPUs is one physical core. One BLS signature took 452 µs.
- One signing request from the instance took 715 µs at the median (p99 about 1.1 ms): the vsock hop
  adds about 265 µs to the signature. These numbers predate TLS on that connection.
- Under load the enclave signed 2,150 to 2,160 signatures per second, close to what its core can
  compute. That was measured with an earlier client that sent up to 8 requests per write; the
  current client sends one request at a time per connection and has not been measured on Nitro yet.
- Debug and production mode signed at the same rate.
- Enclave memory comes in the steps of the allocator's reservation (1 GiB with hugepages). The
  signer left about 800 MB of 1024 MiB unused. The enclave image is about 80 MB.
- The enclave accepted connections about 2.3 s after `nitro-cli run-enclave` started. Provisioning
  10,000 keys took about 2 s; after `systemctl restart web3signer-enclave` the keys were back about
  8 s later. That was measured when the enclave unit provisioned the enclave itself; Web3Signer adds
  up to one status interval, 5 s.
