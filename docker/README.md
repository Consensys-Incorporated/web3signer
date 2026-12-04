## Web3Signer Docker images

Web3Signer is published as two Docker image variants. Both ship the same Web3Signer distribution; they differ in the base image and how Web3Signer is launched. The exact base images — including their digest pins — are declared in [`docker/Dockerfile`](Dockerfile) and [`docker/Dockerfile.distroless`](Dockerfile.distroless), which are the source of truth for this page. The table below only summarises the trade-offs.

| Variant | Tag suffix | Base image | Shell / package manager | Read-only filesystem |
| ------- | ---------- | ---------- | ----------------------- | -------------------- |
| Default (`docker/Dockerfile`) | *(none)* e.g. `consensys/web3signer:latest` | Ubuntu + Eclipse Temurin JRE | Yes | Requires a writable `/tmp` |
| Distroless (`docker/Dockerfile.distroless`) | `-distroless` e.g. `consensys/web3signer:latest-distroless` | Google Distroless (Debian-based, `nonroot` user) | No | Works with `--read-only` out of the box |

Pick the distroless variant when you want a smaller attack surface (no shell, no package manager), non-root execution by default, and the ability to run under a read-only root filesystem.

## Enclave image

The enclave signer for AWS Nitro Enclaves is published from [`docker/Dockerfile.enclave`](Dockerfile.enclave) with the `-nitro-enclave` tag suffix, e.g. `consensys/web3signer:26.12.0-nitro-enclave`, for `linux/amd64` and `linux/arm64`. It is not run with `docker run`: `nitro-cli build-enclave` turns it into an enclave image file (EIF) and prints its PCR0, which goes in the KMS key policy.

Pull it by the digest given in the release notes, so the key policy trusts exactly that image. Tags such as `latest-nitro-enclave` move to each new release, whose image has a new PCR0 that KMS refuses until the key policy has it.

```sh
docker pull consensys/web3signer@sha256:<digest>
docker tag consensys/web3signer@sha256:<digest> web3signer-enclave:<release-tag>
nitro-cli build-enclave --docker-uri web3signer-enclave:<release-tag> --output-file web3signer-enclave.eif
```

To check the published image against the source, build it yourself from a clean clone at the release tag, then compare the PCR0 of both EIFs. Build both EIFs on the same machine, so that they use the same Nitro CLI, whose kernel and init are part of PCR0. Compare PCR0, not the image digests, which include the build time, nor the EIF files, which differ even when their PCR0 is the same.

```sh
git checkout <release-tag>
docker build -f docker/Dockerfile.enclave -t web3signer-enclave:own .
nitro-cli build-enclave --docker-uri web3signer-enclave:own --output-file own.eif
nitro-cli describe-eif --eif-path own.eif | jq -r .Measurements.PCR0
nitro-cli describe-eif --eif-path web3signer-enclave.eif | jq -r .Measurements.PCR0   # the published image, built above
```

## Building locally

### From a pre-built distribution (recommended)

From the root of the project (this is how CI builds the published images):

```sh
./gradlew distTar

# Default image
docker build --no-cache --pull \
  --build-arg TAR_FILE=./build/distributions/web3signer-develop.tar.gz \
  -f ./docker/Dockerfile -t web3signer:develop .

# Distroless image
docker build --no-cache --pull \
  --build-arg TAR_FILE=./build/distributions/web3signer-develop.tar.gz \
  -f ./docker/Dockerfile.distroless -t web3signer:develop-distroless .

docker run --rm -it web3signer:develop --version
docker run --rm -it web3signer:develop-distroless --version
```

### Docker only (no local Java)

Omit `TAR_FILE` and the Dockerfile builds the distribution inside Docker with `./gradlew distTar` (Temurin JDK build stage; the Gradle cache is kept in a BuildKit cache mount). This requires BuildKit (the default since Docker 23) and network access to Maven Central and the Gradle plugin portal. Build from a git checkout so the version is correct; without `.git` the version reports `UNKNOWN+develop`.

```sh
docker build -f ./docker/Dockerfile -t web3signer:local .
docker build -f ./docker/Dockerfile.distroless -t web3signer:local-distroless .
docker run --rm web3signer:local --version
```

With Docker Compose:

```yaml
services:
  web3signer:
    build:
      context: .            # repository root
      dockerfile: docker/Dockerfile   # or docker/Dockerfile.distroless
    image: web3signer:local
    ports:
      - "9000:9000"
    command: ["eth2", "--slashing-protection-enabled=false"]
```

Then run `docker compose up --build`.

#### Building straight from GitHub (no clone)

The build context can be a remote git URL. The URL must end in `.git` before the `#<ref>` fragment, and the ref must contain the Dockerfile change that makes `TAR_FILE` optional. Set `BUILDKIT_CONTEXT_KEEP_GIT_DIR=1` so `.git` is kept and the version comes from `git describe --tags`: a release tag reports the tag (e.g. `26.9.0`), any other ref reports the nearest tag plus commit suffix (e.g. `26.9.0+3-gabc1234`), or `UNKNOWN+g<hash>` if no tag is reachable. Without the argument it reports `UNKNOWN+develop`. Prefer a release tag.

```sh
docker build --build-arg BUILDKIT_CONTEXT_KEEP_GIT_DIR=1 \
  -f docker/Dockerfile -t web3signer:local \
  'https://github.com/Consensys-Incorporated/web3signer.git#<release-tag>'
```

```yaml
services:
  web3signer:
    build:
      context: https://github.com/Consensys-Incorporated/web3signer.git#<release-tag>   # or #master
      dockerfile: docker/Dockerfile   # or docker/Dockerfile.distroless
      args:
        BUILDKIT_CONTEXT_KEEP_GIT_DIR: "1"
    image: web3signer:local
    ports:
      - "9000:9000"
    command: ["eth2", "--slashing-protection-enabled=false"]
```

## Running the distroless image

Default run — works exactly like the standard image:

```sh
docker run -p 9000:9000 consensys/web3signer:latest-distroless eth2 ...
```

Hardened run with a read-only root filesystem:

```sh
docker run --read-only -p 9000:9000 \
  consensys/web3signer:latest-distroless \
  eth2 --slashing-protection-enabled=false
```

`--read-only` works without any `--tmpfs /tmp` mount because:

- `-XX:-UsePerfData` disables the JVM's `hsperfdata_*` writes to `/tmp`.
- `libblst.so` is pre-extracted to `/opt/web3signer/native-libs/` at image build time and pointed to by `-Djava.library.path`, so jblst never unpacks it at startup.
- The other shaded native libraries in the classpath (Netty native transports, netty-tcnative, jffi, conscrypt) are not exercised by Web3Signer's runtime because Vert.x uses its NIO transport by default.

If you add your own tooling or dependencies that do touch `/tmp`, add `--tmpfs /tmp:rw,size=64m` (or, in Kubernetes, an `emptyDir` volume with `medium: Memory` mounted at `/tmp`) alongside `--read-only`.

### Using the Key Manager API under `--read-only`

Importing a keystore via the Key Manager API normally writes a `.json` file into the configured key-config-path, which fails on a read-only rootfs. Pass the hidden flag `--Xkey-manager-skip-keystore-storage=true` on the `eth2` subcommand to keep imported keys in memory only:

```sh
docker run --read-only -p 9000:9000 \
  consensys/web3signer:latest-distroless \
  eth2 --key-manager-api-enabled=true --Xkey-manager-skip-keystore-storage=true ...
```

Tradeoff: keys imported at runtime are lost on restart, so operators must have their own re-import or backup strategy.

### Passing JVM options to the distroless image

The default image reads the `JAVA_OPTS` environment variable in its shell launcher. The distroless image has no shell and invokes `java` directly, so `JAVA_OPTS` is ignored. To pass JVM options (heap size, GC flags, system properties, JMX, etc.), use one of the environment variables the JVM launcher itself honors:

- **`JDK_JAVA_OPTIONS`** (JDK 9+, preferred) — only read by the `java` launcher; prints `NOTE: Picked up JDK_JAVA_OPTIONS: ...` once at start.
- **`JAVA_TOOL_OPTIONS`** — read by every JVM-based tool; prints `Picked up JAVA_TOOL_OPTIONS: ...` on every JVM start (including short-lived tools). Useful if the same env needs to work for both the default and distroless variants.

Example:

```sh
docker run -p 9000:9000 \
  -e JDK_JAVA_OPTIONS='-Xmx3g -Xms2g -XX:+UseG1GC' \
  consensys/web3signer:latest-distroless eth2 ...
```

Both `-D...` system properties and JMX flags work the same way:

```sh
-e JDK_JAVA_OPTIONS='-Xmx3g -Dlog4j.configurationFile=/var/config/log4j2.xml -Dcom.sun.management.jmxremote.port=9010 ...'
```

Note: quoting rules differ from shell — values containing spaces need backslash-escaping (e.g. `-Dfoo=bar\ baz`). For the usual web3signer flags this rarely matters.

### Writable mounts for application data

As with the default image, a writable mount is still required for any on-disk data path (file-based slashing-protection DB, file logs). Mount those paths as volumes; only the container's root filesystem is read-only.

## Verifying image signatures and attestations

Published images (both variants and the enclave image, both `linux/amd64` and `linux/arm64`) are:

- **Signed** with [cosign](https://docs.sigstore.dev/) using keyless signing (GitHub Actions OIDC + Sigstore transparency log — no private keys involved).
- Shipped with **SLSA provenance** and an **SPDX SBOM** attached as OCI referrers.

Verify a signature:

```sh
cosign verify consensys/web3signer:<tag> \
  --certificate-identity-regexp '^https://github\.com/Consensys-Incorporated/web3signer/\.github/workflows/ci_main\.yml@refs/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Inspect the attestations:

```sh
# SLSA provenance (includes source repo, commit, build invocation)
docker buildx imagetools inspect consensys/web3signer:<tag> --format '{{json .Provenance}}'

# SPDX SBOM (consumable by Docker Scout, Trivy, Grype, etc.)
docker buildx imagetools inspect consensys/web3signer:<tag> --format '{{json .SBOM}}'
```
