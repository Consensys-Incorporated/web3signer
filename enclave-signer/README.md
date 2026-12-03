# Enclave signer

`enclave-signer` is the program that runs inside the enclave. It holds the BLS secret keys and
signs for Web3Signer over the protocol described in
[`enclave-protocol/README.md`](../enclave-protocol/README.md).

## What runs in the enclave

The enclave image, built by `docker/Dockerfile.enclave`, holds:

- a `jlink` runtime with `java.base` only, built in the Dockerfile. Both modules compile with
  `--limit-modules java.base`, so code that needs another JDK module does not build;
- this module's jar and the `enclave-protocol` jar, nothing else. `verifyEnclaveClasspath` fails the
  build when `runtimeClasspath` holds any other dependency;
- `native/libblst.so`, taken from the `tech.pegasys:jblst` jar for the target architecture
  (`-PenclaveArch=amd64|arm64`).

`./gradlew :enclave-signer:enclaveImage` assembles the jars and the library in
`enclave-signer/build/enclave-image`, which the Dockerfile copies into the image.

The library needs `libstdc++.so.6`, `libgcc_s.so.1` and `libc.so.6`, which is why the image is
based on `distroless/cc`.

Two builds of the same commit give the same image, and so the same PCR0. The jars are
reproducible by Gradle's defaults, and the Dockerfile gives every file a fixed time
(`SOURCE_DATE_EPOCH`, default 0). `docker/test-enclave-reproducible.sh` builds twice and fails if
the images differ, and CI runs it. PCR0 also covers the Nitro CLI kernel and ramdisk blobs, so it
only repeats with the same version of Nitro CLI.

## Command line

`EnclaveSignerApp` takes exactly three options, each once:

```
--platform=<aws-nitro|dev> --listen=<address> --blst-library=<path>
```

Anything else exits with code 2. `--listen` takes the address forms in
[Transports and addresses](../enclave-protocol/README.md#transports-and-addresses). `--blst-library`
is the path of `libblst.so`. The `dev` evidence proves nothing (it is the release key itself), so the
`dev` platform is for development and tests only.

## BLS through FFM, not jblst

`Blst` binds the blst C functions it needs (`blst_sign_pk_in_g1`, `blst_hash_to_g2` and five
others) with the Foreign Function and Memory API. It does not use jblst's Java classes.

The native code is the same in both cases. The `libblst.so` that jblst ships exports both its JNI
wrappers (`Java_supranational_*`) and the blst C API (`blst_*`). The enclave calls the C API of the
same binary that Web3Signer calls through JNI, and a signature costs the same through either path.

Using jblst's classes in the enclave would bring:

- **Another dependency on the trusted classpath.** jblst's POM declares a runtime dependency on
  Guava, which this repository resolves to its current Guava version. jblst's classes do not use
  it, but it would have to be excluded on every upgrade to keep `verifyEnclaveClasspath` passing.
- **jblst's library loader.** It copies the native library to a temp directory on first use (see
  `docker/Dockerfile.distroless` for the workaround); with FFM the enclave never loads `blstJNI`.
- **Natives for every platform.** The jblst jar carries libraries for five platforms. The enclave
  image takes the one `libblst.so` it runs.

The cost is a binding to maintain: the signatures in `Blst` must match the blst version that jblst
ships. `BlstTest` checks the binding against the signatures of the Ethereum BLS test vectors and
one known public key, and `ProvisioningTest.provisionsKeysThatSign` against Teku's `BLS.sign` for
random keys and signing roots, so a jblst upgrade that changes the C API fails those tests.
