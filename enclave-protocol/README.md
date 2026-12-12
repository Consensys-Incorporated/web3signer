# Enclave signer protocol

`enclave-protocol` is the wire protocol between Web3Signer and the enclave signer, a small program
that holds BLS secret keys inside an enclave (AWS Nitro Enclaves today). Both sides use it: the
enclave signer (`enclave-signer`) and the host side (`enclave-host`, `signing`).

| Package | Contents |
|---|---|
| `enclave.protocol` | The codec: `Frames`, `Messages` (SSZ bodies and their records), `Ssz`, `Protocol` constants, `UnsupportedProtocolVersionException`. The signing requests: `SignRequests`, `SignType`, `Containers` |
| `enclave.transport` | `EnclaveAddress`, `Connection`, `Listener`; TCP and vsock behind them; `Tls` and `TlsConnection`, TLS over any `Connection` |
| `enclave.client` | `EnclaveClient`, `ProvisioningSession`, `EnclaveException`, `EnclaveUnavailableException`, `PartialLoadException` |

## Design

- **The enclave has no network.** Its only channel to the parent instance is a vsock stream socket.
  The protocol needs a byte stream and nothing else.
- **SSZ bodies.** Every message body is [SSZ](https://github.com/ethereum/ssz-specs), as in the
  consensus layer. The module carries its own codec for the small part of SSZ it needs (containers
  of `Boolean`, `Uint8`, `Uint16`, `Uint32`, `Uint64`, byte vectors and byte lists, with the byte
  lists last, and lists of fixed-size containers). An encoder and its decoder list the fields in
  the same order as the SSZ type, and tests check every message against Teku's SSZ implementation.
- **The enclave image stays minimal.** The signer runs on a jlink `java.base` runtime. This module
  depends on the JDK only, and `enclave-signer` fails its build if anything else reaches its runtime
  classpath.
- **Signing is the hot path.** One signature costs about 450 µs of CPU in the enclave, and the
  signer signs the requests of one connection one after another. The client therefore sends one
  request at a time on each of a pool of connections, and the enclave's CPUs work through them in
  parallel ([Client behaviour](#client-behaviour)).
- **Every connection is TLS 1.3 with a client certificate**, from its first byte ([TLS](#tls)).
  Access to the keys is granted by whoever sealed them: the key bundle carries a trust certificate,
  sealed under its data key, and once the enclave has installed it, the handshake admits only
  clients whose certificate it accepts. Those get signatures only under eth2 domains. The enclave
  does not support Web3Signer's signing extension endpoint or commit-boost. Slashing protection
  stays in Web3Signer.
- **The enclave computes the signing root.** A signing request carries the block header or
  attestation data, or for other message types its object root and type, not a root to sign
  blindly. The enclave builds the domain itself, computes the signing root, and signs only when it
  equals the signing root in the request ([Signing checks](#signing-checks)).

## Transports and addresses

| Form | Use |
|---|---|
| `vsock:<cid>:<port>` | Connect to an enclave, for example `vsock:16:5000`. CIDs 0, 1, 2 and 4294967295 are refused |
| `vsock:<port>` | Listen inside the enclave, any CID |
| `tcp:<host>:<port>` | Connect or listen over TCP: the `dev` platform and tests |

vsock is used through the FFM API (`AF_VSOCK` on Linux), without native code of our own. `ECONNRESET`,
`ENOTCONN` and a read of 0 bytes all mean that the peer is gone.

Both run TLS on top (see below); there is no plaintext mode.

## TLS

- **Parameters, both ends:** `TLSv1.3` only, `TLS_AES_256_GCM_SHA384`, named group `x25519`.
  Session caches hold one session. No session is resumed, since a resumed session skips the
  certificate checks: the hosts create their engines without host and port, so they never offer a
  session again, and the enclave sends no session tickets, so no client has one to offer. The
  enclave sets `jdk.tls.server.newSessionTicketCount=0` before its first TLS use (the JDK reads it
  only then) and refuses to start if a client could still resume a session. Independently of JSSE,
  the enclave checks the peer certificate against the installed trust certificate again when it
  starts serving a trusted connection, so a resumed session cannot skip that check either.
  `TlsConnection` runs an `SSLEngine` over any `Connection`, since vsock is not a
  `java.net.Socket`; a frame goes out as one TLS record where it fits.
- **The enclave's key:** EC P-256, generated at every start, in a self-signed X.509 v3 certificate
  `CN=web3signer enclave signer`. `GET_EVIDENCE` binds its DER SubjectPublicKeyInfo into the
  evidence (on AWS Nitro, the attestation document's `user_data`). The provisioning host (Web3Signer,
  or `web3signer enclave provision`) checks it against the attestation document before it asks KMS
  for the data key, and KMS then validates the document. Web3Signer keeps the key in memory, and its
  signing connections, including the health check's `STATUS`, accept no other. The `STATUS`
  requests of Web3Signer's monitor and the two subcommands accept any enclave key, so
  `web3signer enclave status` can succeed while Web3Signer's health check is DOWN. The dev platform
  has no attestation.
- **Client certificates:** the enclave requires a client certificate on every connection, and JSSE
  checks that the peer holds its key. Until a trust certificate is installed (`LOAD_TRUST`), any
  certificate passes the handshake, and the connection is untrusted
  ([Connections and trust](#connections-and-trust)). Afterwards the handshake admits only a
  chain that the installed trust certificate accepts, by the JDK's PKIX trust manager with the
  trust certificate as its only trust anchor (`TrustRules`), as a TLS server with that certificate
  in its trust store decides. So the trust certificate itself is accepted whatever its extensions,
  `CA:TRUE` included; otherwise the chain must lead to the trust certificate through valid CA
  certificates, intermediates included, and the client certificate must be valid and, if it has a
  key usage or an extended key usage, allow TLS client authentication (`digitalSignature`,
  `clientAuth`). One rule is added to the JDK's: the trust certificate must be valid too. Validity
  is checked when the connection opens; an open connection is not checked again. One trust
  certificate is installed per enclave start.
- **Handshake failures:** a peer that closes or resets the connection during the handshake gives a
  `ConnectException`, which is worth trying again later (the signer drops connections past its
  limit and while it restarts); a TLS alert or an untrusted key is permanent. A refused client
  certificate shows as `The enclave signer does not accept this client certificate`; in TLS 1.3 it
  can arrive with the first answer rather than in the handshake.

## Constants

| Name | Value | Description |
|---|---|---|
| `MAX_BODY_SIZE` | `2**20` (= 1,048,576) | Bytes in a frame body |
| `MAX_ERROR_MESSAGE_SIZE` | `2**8` (= 256) | Bytes in an `ErrorMessage` |
| `MAX_NONCE_SIZE` | `2**6` (= 64) | Bytes in a `Nonce` |
| `MAX_PUBLIC_KEYS_PAGE` | `2**12` (= 4,096) | Public keys in one `GET_PUBLIC_KEYS` response |
| `MAX_LOAD_KEYS` | `2**12` (= 4,096) | Sealed keys in one `LOAD_KEYS` request |
| `MAX_KEYS` | `2**17` (= 131,072) | Keys one signer holds |
| `MAX_VERSION_SIZE` | `2**8` (= 256) | Bytes in a `SignerVersion` |
| `MAX_RELEASE_KEY_SIZE` | `2**11` (= 2,048) | Bytes in a `ReleaseKey` |
| `MAX_EVIDENCE_SIZE` | `2**16` (= 65,536) | Bytes in a `PlatformEvidence` |
| `MAX_BLOB_SIZE` | `2**16` (= 65,536) | Bytes in a `ReleaseBlob` |
| `MAX_CERTIFICATE_SIZE` | `2**12` (= 4,096) | Bytes in a `TrustCertificate` |

## Frames

Every request and every response is one frame: a fixed header, then a body of `length` bytes.

```
frame  = header ‖ body
header = SSZ(FrameHeader)                9 bytes
body   = SSZ(content)                    header.length bytes
```

```python
class FrameHeader(Container):
    length: Uint32       # bytes of the body, 0 to MAX_BODY_SIZE
    request_id: Uint32   # chosen by the client, echoed in the response
    kind: Uint8          # request: the opcode; response: the result code
```

- **Body:** a request's body is the request content of the message its `kind` names (see
  [Messages](#messages)). A response with `kind` `OK` carries that message's response content. Any
  other result code carries an [`ErrorMessage`](#errormessage), printable ASCII, as the consensus
  req/resp errors do. The enclave fills it with fixed text only, never with anything that depends on
  secret data.
- **Byte order:** every integer is little-endian, as in all SSZ.
- **Request ids:** the response to a request carries the same `request_id`. On one connection the
  server reads one request at a time and answers in request order. The client sends one request at
  a time per connection, checks the request id of every answer, and drops the connection on a
  mismatch.
- **Errors:** a `length` above `MAX_BODY_SIZE`, a request `length` above its opcode's limit (below),
  a malformed response body or an answer to another request closes the connection. A malformed
  request body is answered with `BAD_REQUEST`; the frame boundaries are intact, so the connection
  stays. The body of an unknown opcode is discarded unread and answered with `UNSUPPORTED`.
- **Request limits:** the server refuses a request body longer than its message allows before it
  reads it, so that a stalled request holds little memory.

  | Opcode | Max request body |
  |---|---|
  | `STATUS` | 0 |
  | `GET_PUBLIC_KEYS` | 8 |
  | `SIGN_BLOCK` | 228 |
  | `SIGN_ATTESTATION` | 244 |
  | `SIGN_OBJECT_ROOT` | 149 |
  | `GET_EVIDENCE` | 64 |
  | `UNWRAP_DEK` | 65,541 |
  | `LOAD_KEYS` | 442,373 |
  | `LOAD_TRUST` | 4,128 |

For example, a `STATUS` request with request id 7 has an empty body, and a `RESOURCE_UNAVAILABLE`
answer to request 7 carries the error message `no key`:

```
00000000 07000000 01                      length 0, request id 7, STATUS
06000000 07000000 03 6e6f206b6579         length 6, request id 7, RESOURCE_UNAVAILABLE, "no key"
```

## Messages

Protocol version 2. A request is a frame whose `kind` is the opcode, and its body is the request
content below. The response is a frame whose `kind` is the result code. With `OK` its body is the
response content below; with any other result it is an `ErrorMessage`.

A body that is a single list or value is that type on its own, not a container around it, as in the
consensus req/resp protocol (`BeaconBlocksByRoot`, `Ping`). A message with no content has an empty
body, since SSZ has no empty container.

### Types

#### `ErrorMessage`

```python
class ErrorMessage(List[Byte]):
    """
    The error message of a response whose result is not ``OK``.
    """

    LIMIT = MAX_ERROR_MESSAGE_SIZE
```

#### `Nonce`

```python
class Nonce(List[Byte]):
    """
    The caller's nonce in a ``GET_EVIDENCE`` request, bound into the evidence.
    """

    LIMIT = MAX_NONCE_SIZE
```

#### `PlatformEvidence`

```python
class PlatformEvidence(List[Byte]):
    """
    The platform's evidence for a release key, in a ``GET_EVIDENCE`` response.
    """

    LIMIT = MAX_EVIDENCE_SIZE
```

#### `PublicKeys`

```python
class PublicKeys(List[Bytes48]):
    """
    Compressed BLS public keys returned in a ``GET_PUBLIC_KEYS`` response.
    """

    LIMIT = MAX_PUBLIC_KEYS_PAGE
```

#### `ReleaseBlob`

```python
class ReleaseBlob(List[Byte]):
    """
    The data key encrypted to a release key, sent in an ``UNWRAP_DEK`` request.
    """

    LIMIT = MAX_BLOB_SIZE
```

#### `ReleaseKey`

```python
class ReleaseKey(List[Byte]):
    """
    The DER SubjectPublicKeyInfo of an RSA release key, in a ``GET_EVIDENCE``
    response.
    """

    LIMIT = MAX_RELEASE_KEY_SIZE
```

#### `SealedKeys`

```python
class SealedKeys(List[SealedKey]):
    """
    BLS secret keys sealed under the data key, sent in a ``LOAD_KEYS`` request.
    """

    LIMIT = MAX_LOAD_KEYS
```

#### `TrustCertificate`

```python
class TrustCertificate(List[Byte]):
    """
    The DER X.509 trust certificate of a key bundle, in a ``LOAD_TRUST`` request.
    """

    LIMIT = MAX_CERTIFICATE_SIZE
```

#### `SignerVersion`

```python
class SignerVersion(List[Byte]):
    """
    The signer's implementation version, printable ASCII, in a ``STATUS`` response.
    """

    LIMIT = MAX_VERSION_SIZE
```

### Containers

#### `BeaconBlockHeader`

```python
class BeaconBlockHeader(Container):  # 112 bytes
    slot: Uint64
    proposer_index: Uint64
    parent_root: Bytes32
    state_root: Bytes32
    body_root: Bytes32
```

#### `Checkpoint`

```python
class Checkpoint(Container):  # 40 bytes
    epoch: Uint64
    root: Bytes32
```

#### `AttestationData`

```python
class AttestationData(Container):  # 128 bytes
    slot: Uint64
    index: Uint64
    beacon_block_root: Bytes32
    source: Checkpoint
    target: Checkpoint
```

#### `SealedKey`

```python
class SealedKey(Container):
    pubkey: Bytes48
    nonce: Bytes12
    ciphertext: Bytes48
```

### STATUS

**Opcode:** `0x01`

No Request Content.

Response Content:

```
(
  protocol_version: Uint8
  platform: Uint8
  cpus: Uint16
  key_count: Uint32
  trust_installed: Boolean
  boot_id: Bytes16
  version: SignerVersion
)
```

Reports what the signer is and what it holds. `protocol_version` comes first, so that a client can
refuse a signer of another version even when the rest of its answer has another layout (see
[Versioning](#versioning)). `platform` is `0` dev or `1` AWS Nitro. `cpus` is the processors
available to the signer, capped at 65,535. `key_count` is the number of loaded keys.
`trust_installed` says whether a trust certificate is installed, so that a provisioning host knows
whether its `LOAD_TRUST` will be the first install. `boot_id` is 16 random bytes chosen when the
signer starts: a new boot id means that the enclave restarted and lost its keys. `version` is the
signer's implementation version, printable ASCII because it ends up in logs.

### GET_PUBLIC_KEYS

**Opcode:** `0x02`

Request Content:

```
(
  offset: Uint32
  limit: Uint32
)
```

Response Content:

```
(
  PublicKeys
)
```

Returns up to `limit` public keys from position `offset`, in load order. `limit` is 1 to
`MAX_PUBLIC_KEYS_PAGE`; anything else is a `BAD_REQUEST`. The signer fills every page up to `limit`,
so a page shorter than `limit` is the last one.

### Signing requests

Three opcodes sign. All answer with the compressed signature:

```
(
  Bytes96
)
```

Every request has the same body: the key, the fork fields of the network, the part that is signed
and the signing root the caller expects. Only the payload differs by opcode. `SIGN_OBJECT_ROOT` also
has a `type` before its payload.

```
pubkey: Bytes48
fork_version: Bytes4
genesis_validators_root: Bytes32
type: Uint8                  # SIGN_OBJECT_ROOT only
payload                      # by opcode, below
signing_root: Bytes32
```

The enclave computes the signing root itself ([Signing checks](#signing-checks)). As in the
consensus spec, the signing root is `hash_tree_root(SigningData(object_root, domain))`, with:

```
domain         = domain_type ‖ fork_data_root[:28]
fork_data_root = hash_tree_root(ForkData(fork_version, genesis_validators_root))
```

| Opcode | Name | Payload | Domain type | Fork version and root |
|---|---|---|---|---|
| `0x04` | `SIGN_BLOCK` | `header: BeaconBlockHeader` | `0x00000000` BEACON_PROPOSER | request |
| `0x05` | `SIGN_ATTESTATION` | `data: AttestationData` | `0x01000000` BEACON_ATTESTER | request |
| `0x06` | `SIGN_OBJECT_ROOT` | `object_root: Bytes32` | by `type`, below | by `type`, below |

For `SIGN_BLOCK` and `SIGN_ATTESTATION` the object root is the hash tree root of the payload.

`SIGN_OBJECT_ROOT` signs a 32-byte `object_root` that the caller already computed, for the message
types whose containers the enclave does not parse. `type` picks the domain:

| Code | Type | Domain type | Fork version and root |
|---|---|---|---|
| 1 | `AGGREGATION_SLOT` | `0x05000000` SELECTION_PROOF | request |
| 2 | `AGGREGATE_AND_PROOF` | `0x06000000` | request |
| 3 | `RANDAO_REVEAL` | `0x02000000` RANDAO | request |
| 4 | `SYNC_COMMITTEE_MESSAGE` | `0x07000000` SYNC_COMMITTEE | request |
| 5 | `SYNC_COMMITTEE_SELECTION_PROOF` | `0x08000000` | request |
| 6 | `SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF` | `0x09000000` CONTRIBUTION_AND_PROOF | request |
| 7 | `PAYLOAD_ATTESTATION_MESSAGE` | `0x0C000000` PTC_ATTESTER | request |
| 8 | `VOLUNTARY_EXIT` | `0x04000000` | request |
| 9 | `DEPOSIT` | `0x03000000` | request's fork version, zero root |
| 10 | `BUILDER_REQUEST_AUTH` | `0x0B000001` | request's fork version, zero root |
| 11 | `VALIDATOR_REGISTRATION` | `0x00000001` APPLICATION_BUILDER | request's fork version, zero root |
| 12 | `PROPOSER_PREFERENCES` | `0x0D000000` | request |
| 13 | `BEACON_BUILDER` | `0x0B000000` | request |

`BEACON_BUILDER` signs an execution payload bid or envelope, which share the domain.

A `type` that is not in the table is `UNSUPPORTED`, so a newer client can tell an older signer from
a malformed request. For `DEPOSIT`, `BUILDER_REQUEST_AUTH` and `VALIDATOR_REGISTRATION` the domain
uses a zero genesis validators root, whatever the request carries.

The enclave does not know the network, so it signs with the `fork_version` it is given. The caller
must pass the fork version the spec's domain uses for the message.

### Signing checks

The signer answers a signing request in this order, and stops at the first check that fails:

1. The connection is trusted, or `NOT_INITIALIZED` (`provision the enclave first`).
2. The signer is initialized, or `NOT_INITIALIZED`.
3. The body decodes, or `BAD_REQUEST`, or `UNSUPPORTED` for a `type` that is not in the table.
4. The signer holds `pubkey`, or `RESOURCE_UNAVAILABLE`.
5. The signing root the enclave computed equals `signing_root`, or `SIGNING_ROOT_MISMATCH`.

The enclave logs a `SIGNING_ROOT_MISMATCH` at warn.

### GET_EVIDENCE

**Opcode:** `0x10`

Request Content:

```
(
  Nonce
)
```

Response Content:

```
(
  evidence_type: Uint8
  release_key: ReleaseKey
  evidence: PlatformEvidence
)
```

Starts [provisioning](#provisioning). The signer generates a fresh RSA release key and returns its
DER SubjectPublicKeyInfo as `release_key`, with the platform's evidence that binds it and the nonce,
which is the whole request. Evidence is the platform's proof of what runs in the enclave (the IETF
RATS term). Evidence types: `0` dev, `1` an AWS Nitro attestation document whose public key is the
release key. A platform that produces no evidence answers `EVIDENCE_FAILED`. The host asks for a
release only for evidence that carries the nonce it sent and binds the TLS key of this connection:
it does not ask for the data key with evidence from an earlier request, or from an enclave other
than the one at the end of the connection. The key release service never sees the nonce or the
connection, so this binds the host, not someone who can call that service directly. Dev evidence
proves nothing and is not checked.

One `GET_EVIDENCE` runs at a time across all connections: one that arrives while another runs
answers `RESOURCE_UNAVAILABLE` and changes nothing. A provisioning needs only one, and many at once
could keep one of them running past the watchdog's limit.

The release key travels beside the evidence because some platforms only have room for a hash of it
inside: SEV-SNP and TDX reports carry 64 bytes of our data. The key release service must encrypt to
a release key the evidence binds. For AWS Nitro it does by construction: KMS verifies the document
and encrypts to the public key inside it, so the separate field is informational. A platform that
only binds a hash needs that hash checked against the release key.

### UNWRAP_DEK

**Opcode:** `0x11`

Request Content:

```
(
  format: Uint8
  blob: ReleaseBlob
)
```

No Response Content.

Hands the signer the release blob that a key release service encrypted to the release key of the
last `GET_EVIDENCE` on this connection. The signer opens it and keeps the data key pending on the
connection for `LOAD_TRUST`. Format `1` is the CMS EnvelopedData that AWS KMS returns for a
recipient; another format is `UNSUPPORTED`. The release key serves this one attempt whatever its
outcome, and every blob that does not open is answered with the same `UNWRAP_FAILED`. Without a
release key the answer is `INVALID_STATE`.

### LOAD_KEYS

**Opcode:** `0x12`

Request Content:

```
(
  SealedKeys
)
```

Response Content:

```
(
  loaded: Uint32
  duplicates: Uint32
  rejected: Uint32
)
```

Adds sealed BLS keys to the signer, 1 to `MAX_LOAD_KEYS` per request. It needs a trusted connection
(else `INVALID_STATE`) that holds a data key from its own `LOAD_TRUST` (else `INVALID_STATE`). The
data key encrypts each 32-byte secret with AES-256-GCM, with the public key as additional data;
`ciphertext` is the encrypted secret followed by the tag. The signer opens every entry, also those
of keys it already holds. `loaded` counts the keys added, `duplicates` the entries that open and
match a public key already loaded, by an earlier request or an earlier entry of this one, and
`rejected` the entries that did not open or whose secret does not match its public key, held keys
included. A request whose new keys would take the signer past `MAX_KEYS` adds nothing and is
answered with `KEY_LIMIT_REACHED`; duplicates do not count. `loaded + duplicates + rejected` always
equals the number of entries, and the client treats any other answer as malformed. The data key
stays with the connection for further requests.

### LOAD_TRUST

**Opcode:** `0x13`

Request Content:

```
(
  nonce: Bytes12
  tag: Bytes16
  certificate: TrustCertificate
)
```

No Response Content.

Hands the signer the bundle's trust certificate, which says who may use the keys sealed under the
same data key. `tag` is the AES-256-GCM tag, under the connection's pending data key from
`UNWRAP_DEK` and with `nonce`, of an empty plaintext with the ASCII label
`web3signer-enclave-trust-certificate-v1` followed by the certificate as additional data
(`SealedTrust.additionalData`). An empty certificate or a body that does not decode is a
`BAD_REQUEST`; without a pending data key the answer is `INVALID_STATE`. The signer answers
`TRUST_REJECTED`, with the reason, when the tag does not verify, the certificate is not exactly one
DER certificate or is not valid now, another trust certificate is installed, or it does not accept
this connection's own client chain; the JDK words that last reason. Either
way the pending data key leaves the pending state: refused, including a malformed request
(`BAD_REQUEST`), it is zeroed; accepted, it is the connection's data key for `LOAD_KEYS`, replacing
and zeroing the one before.
The first certificate that passes is installed until the signer restarts, and the same certificate
again is answered `OK`. The first install has just checked this connection's client certificate
against the trust certificate, with the rules of the handshake, so it makes this connection
trusted. Before it answers, the signer closes every other connection accepted before the install.

### Result codes

Result codes 0 to 3 mean what they mean in the consensus req/resp protocol; the protocol's own codes
start at 128.

| Code | Name | Meaning |
|---|---|---|
| 0 | `OK` | Success |
| 1 | `BAD_REQUEST` | Malformed body (req/resp `InvalidRequest`) |
| 2 | `INTERNAL_ERROR` | The signer failed (req/resp `ServerError`) |
| 3 | `RESOURCE_UNAVAILABLE` | The signer is initialized but does not hold the key a signing request asks for (req/resp `ResourceUnavailable`); see below. To `GET_EVIDENCE`: another `GET_EVIDENCE` is running |
| 128 | `UNSUPPORTED` | Unknown opcode, blob format or sign type |
| 129 | `INVALID_STATE` | Provisioning step out of order, or `LOAD_KEYS` on an untrusted connection |
| 130 | `UNWRAP_FAILED` | The release blob did not open |
| 131 | `EVIDENCE_FAILED` | The platform produced no evidence |
| 132 | `KEY_LIMIT_REACHED` | A `LOAD_KEYS` would take the signer past `MAX_KEYS` |
| 133 | `NOT_INITIALIZED` | A signing request or `GET_PUBLIC_KEYS` on an untrusted connection, or reached a signer that is not initialized; see below |
| 134 | `TRUST_REJECTED` | The trust certificate of a `LOAD_TRUST` was not installed |
| 135 | | Reserved |
| 136 | | Reserved |
| 137 | `SIGNING_ROOT_MISMATCH` | The signing root in the request differs from the one the enclave computed |

The first `LOAD_KEYS` answered `OK` initializes the signer until it restarts. Before that, signing
requests and `GET_PUBLIC_KEYS` answer `NOT_INITIALIZED`, so that a host can tell a restarted signer,
which has lost its keys, from one that does not hold a key: a host listing keys right after a
restart must not take the empty set as the signer's keys. Initialization depends on a load answered
`OK`, not on the key count: once initialized, a key the signer does not hold answers
`RESOURCE_UNAVAILABLE`, even if every entry was rejected, and so does a key that a later `LOAD_KEYS`
of the same run has yet to load. A refused `LOAD_KEYS` (`BAD_REQUEST`, `KEY_LIMIT_REACHED`,
`INVALID_STATE`) does not initialize the signer.

## Connections and trust

| Connection state | Set by | Cleared by |
|---|---|---|
| Pending release key | `GET_EVIDENCE` | The next `UNWRAP_DEK`, whatever its outcome; a new `GET_EVIDENCE`; the end of the connection |
| Pending data key | `UNWRAP_DEK` answered `OK` | The next `LOAD_TRUST`, malformed or not (kept or zeroed); a new `GET_EVIDENCE`; the end of the connection |
| Data key | A `LOAD_TRUST` that passes, replacing the one before | A new `GET_EVIDENCE`; the end of the connection |
| Trusted | Accepting the connection after a trust certificate was installed, so before its handshake began, which therefore checked the client against it; the signer checks it again when it starts serving the connection. Or the `LOAD_TRUST` that installs the trust certificate | Never: the connection keeps it until it ends |

| Enclave state | Set by | Cleared by |
|---|---|---|
| Trust certificate installed | The first `LOAD_TRUST` that passes | Only a restart |

An untrusted connection, accepted before the install, may call `STATUS`, `GET_EVIDENCE`,
`UNWRAP_DEK` and `LOAD_TRUST`. Key calls answer `NOT_INITIALIZED` (`provision the enclave first`)
and `LOAD_KEYS` answers `INVALID_STATE`. The `LOAD_TRUST` that installs the trust certificate makes
its connection trusted and closes every other untrusted one before it answers, so that an idle one
keeps none of the 64 connections; a request that still arrives on one is closed unanswered. From
then on only trusted connections are open, and a trusted connection may call everything. The signer
decides when it accepts a connection: one accepted just before the install stays untrusted, even if
its handshake ends after the install and so checked the client against the trust certificate, and
the install closes it with the other untrusted connections.

**Watchdog.** A request that runs longer than 30 s, or 5 min for `LOAD_KEYS`, halts the signer, and
so ends the enclave; running out of memory or a failed accept loop end it too. A request runs from
the moment its frame is read until its answer is ready, so a peer that does not read cannot end the
signer.

## Provisioning

Provisioning moves the data key into the enclave and loads the sealed keys with it. Web3Signer runs
it whenever the enclave runs a boot it has not provisioned; `web3signer enclave provision` runs it
once. `ProvisioningSession` pins one connection, never retries, and waits for each response as long
as its caller allows. One provisioning asks KMS for one release.

```mermaid
sequenceDiagram
  participant H as Host (Web3Signer)
  participant E as Enclave signer
  participant K as AWS KMS
  H->>E: STATUS
  E-->>H: trust_installed, boot_id, …
  H->>E: GET_EVIDENCE(nonce)
  Note over E: new RSA-2048 release key
  E-->>H: evidence type, release key, evidence (PCRs, release key, nonce, TLS key)
  Note over H: the evidence carries this nonce and this connection's TLS key, or stop
  H->>K: Decrypt(wrapped data key, Recipient = evidence)
  K-->>H: CiphertextForRecipient (CMS, encrypted to the release key)
  H->>E: UNWRAP_DEK(format 1, blob)
  Note over E: release key used once; data key pending
  E-->>H: OK
  H->>E: LOAD_TRUST(nonce, tag, trust certificate)
  Note over E: the data key stays with this connection
  opt first install (STATUS showed no trust certificate)
    Note over E: this connection is trusted; every other one accepted before the install is closed
  end
  E-->>H: OK
  H->>E: LOAD_KEYS(sealed keys), repeated
  E-->>H: loaded, duplicates, rejected
```

The whole provisioning runs on one connection: the one whose evidence the key release checked.

Failures:

- **`GET_EVIDENCE` refused** (`EVIDENCE_FAILED`, `INTERNAL_ERROR`): the connection's keys are
  discarded before the new release key is made, so nothing is left behind. A malformed request
  (`BAD_REQUEST`), or one refused because another `GET_EVIDENCE` is running
  (`RESOURCE_UNAVAILABLE`), changes nothing.
- **`UNWRAP_DEK` refused** (`UNWRAP_FAILED`, `UNSUPPORTED`, `BAD_REQUEST`): the release key is used up
  whatever the outcome.
- **`LOAD_TRUST` refused** (`TRUST_REJECTED`, `BAD_REQUEST`): the pending data key is zeroed.
- **`LOAD_KEYS` refused** (`KEY_LIMIT_REACHED`): nothing is added, and the data key stays. A
  malformed `LOAD_KEYS` (`BAD_REQUEST`) changes nothing.

Invariants:

- **No operation returns secret material.** The signing requests return signatures,
  `GET_PUBLIC_KEYS` public keys.
- **Each release key serves one unwrap**, whatever its outcome. A failed unwrap needs a new
  `GET_EVIDENCE`.
- **Every unwrap failure looks the same** (`UNWRAP_FAILED`, the same error message, no padding
  check), so the parent cannot use the enclave as a decryption oracle.
- **A data key lives on one connection**, the one whose `LOAD_TRUST` checked it, until that
  connection sends a new `GET_EVIDENCE` or ends; only a trusted connection can use it.
- **`LOAD_KEYS` only adds keys.** An entry is accepted only if GCM authenticates it, the secret is a
  valid BLS scalar, and its public key equals the entry's. Already loaded keys count as duplicates
  only if their entry passes the same checks; otherwise they are rejected. Removing keys means
  restarting the enclave.
- **The first `LOAD_KEYS` answered `OK` initializes the signer** until it restarts, whatever its
  counts (see [Result codes](#result-codes)).
- **Only a trusted connection loads or uses keys.** The release key is public in the
  `GET_EVIDENCE` answer, so any process that can reach the signer before a trust certificate is
  installed can wrap a data key of its own and install a trust certificate sealed under it. It then
  holds the enclave's one trust certificate until the enclave restarts: only bundles sealed with
  that trust certificate can be loaded, under any data key, by any client the certificate accepts.
  The operator's bundle, sealed for another trust certificate, cannot be loaded. It can never read
  or use keys sealed under a data key it does not have. That is an outage, not a leak.
- **A data key is not a signing-access boundary.** Every client that the installed trust
  certificate accepts can sign with every loaded key, whichever bundle and data key it came from.

## Client behaviour

`EnclaveClient` is shared by everything that signs through the enclave.

- **Connection pool:** signing requests, `STATUS` and `GET_PUBLIC_KEYS` borrow a connection from a
  pool of at most `connections` (default 32), send one request on the caller's thread, read the
  answer and give the connection back. Connections are opened on demand and kept while they work.
  The signer accepts 64 connections, so the default leaves room for provisioning and for other
  clients.
- **Retries:** a request that fails on a pooled connection is sent once more on a new connection,
  because after an enclave restart every pooled connection is stale. A failure on a new connection,
  a timeout and a refusal are not retried. A failed connection is closed and leaves the pool.
  Provisioning is never retried.
- **Listing keys:** `publicKeys` reads the boot id from `STATUS` before and after paging. If it
  changed, the enclave restarted in between and the pages come from two key sets, so the call fails
  with `EnclaveUnavailableException` and the caller can list again. A signer that lists more than
  `MAX_KEYS` keys fails the call the same way, rather than being paged forever. So does a list
  shorter than the first `STATUS` key count or longer than the second: keys are only ever added.
- **Timeouts:** `requestTimeout` (default 2 s) bounds the wait for a free connection and each read
  and write call; the TLS handshake of a new pooled connection may take it plus the connect timeout
  in all. Provisioning responses take the session's timeout (default `DEFAULT_PROVISIONING_TIMEOUT`,
  310 s: the 5 min a `LOAD_KEYS` may run, plus a margin), which is the only limit of a `LOAD_KEYS`.
  A provisioning connection's handshake takes it too, unless the caller gives a shorter limit for
  its connect and handshake together. Every other provisioning request also has a deadline of its
  own, `ProvisioningSession.REQUEST_TIMEOUT` (40 s: the 30 s the signer allows it, plus a margin) or
  the session's timeout if shorter, after which the session closes its connection. `KeyProvisioner`
  limits the connect, the handshake and its first `STATUS` by what is left of its wait (a wait of at
  least 2 s), and starts no attempt with less than 250 ms of it left; its final key-count `STATUS`
  is best effort. `connectTimeout` bounds each connect, pooled or provisioning; it equals
  `requestTimeout` unless given, so that a client with a long request timeout can still give up
  quickly on an address that drops packets. A frame takes at least two reads, the header and the
  body, so a signer that answers slowly but steadily can take longer than one timeout. A request to
  a signer that stops answering fails after about one request timeout (the read on its pooled
  connection). The worst case is a full wait for a free connection, then a stale pooled connection,
  then a new one whose connect runs up to the connect timeout, whose handshake runs up to the
  request timeout plus the connect timeout in all, and whose write and read each run up to the
  request timeout: 5 request timeouts and 2 connect timeouts, 14 s with the defaults.
- **Closing:** `close` closes every connection, provisioning sessions included, which fails the
  requests in flight, and fails the callers that wait for a connection. A connection can be closed
  while another thread is inside a call on it: the socket is shut down at once, which wakes that
  thread, and the descriptor and the native buffers are freed when the call returns, so a descriptor
  number is never reused under a running call.
- **Failures:** `EnclaveUnavailableException` when the enclave cannot answer (timeout, no free
  connection, connection failure, closed client); `EnclaveException` with the result code and the
  enclave's message when it refuses; `UnsupportedProtocolVersionException` from `STATUS` when the
  signer speaks another protocol version, which no retry can fix. `ProvisioningSession.loadKeys`
  throws `PartialLoadException`, with the counts of the requests that succeeded, when a later
  request fails: those keys stay loaded. A request that failed other than by a refusal (a timeout,
  a lost connection) may have loaded its keys as well, since the signer loads before it answers.
  Loading again is safe: keys already held count as duplicates when their entries open.

## Versioning

`STATUS` reports the protocol version as its first field. The client reads it before the rest of
the body and refuses a signer that speaks another version without retrying, so a later `STATUS`
layout is reported as a version mismatch rather than as a malformed answer. A signer answers an
opcode it does not know with `UNSUPPORTED`.

Version 2 replaces the `SIGN` (`0x03`) of version 1, which signed any 32-byte root, with the three
signing opcodes. `0x03` is not reused, and a signer answers it with `UNSUPPORTED`. A client and a
signer from releases on either side of that change refuse each other at `STATUS`.
