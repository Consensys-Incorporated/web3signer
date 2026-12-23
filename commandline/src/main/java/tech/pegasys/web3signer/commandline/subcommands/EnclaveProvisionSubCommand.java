/*
 * Copyright 2026 Consensys Incorporated.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */
package tech.pegasys.web3signer.commandline.subcommands;

import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.host.KeyBundle;
import tech.pegasys.web3signer.enclave.host.KeyBundleFile;
import tech.pegasys.web3signer.enclave.host.KeyProvisioner;
import tech.pegasys.web3signer.enclave.host.KeyReleaseBroker;
import tech.pegasys.web3signer.enclave.host.aws.AwsKmsKeyReleaseBroker;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.enclave.transport.TrustRules;
import tech.pegasys.web3signer.signing.config.EnclavePublicKeyFile;
import tech.pegasys.web3signer.signing.config.EnclaveTlsContexts;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

@Command(
    name = "provision",
    description =
        "Load a key bundle into a running enclave signer: get the enclave's evidence, release"
            + " the data key to it, load the keys. Additive.")
public class EnclaveProvisionSubCommand extends EnclaveSubCommand.Tool {

  @Option(
      names = "--address",
      description = "Enclave signer address: vsock:<cid>:<port> or tcp:<host>:<port>.",
      paramLabel = "<ADDRESS>")
  private String address;

  @Option(
      names = "--bundle",
      description = "Key bundle file written by 'enclave seal'.",
      paramLabel = "<FILE>")
  private Path bundle;

  @Option(
      names = "--tls-keystore-file",
      description =
          "PKCS#12 or JKS keystore with the client certificate that the bundle's trust certificate"
              + " accepts.",
      paramLabel = "<FILE>")
  private Path tlsKeyStoreFile;

  @Option(
      names = "--tls-keystore-password-file",
      description = "File whose first line is the password of the TLS keystore.",
      paramLabel = "<FILE>")
  private Path tlsKeyStorePasswordFile;

  @Option(
      names = "--enclave-public-key-file",
      description =
          "Where to write the enclave signer's TLS public key for Web3Signer"
              + " (`--Xenclave-signer-public-key-file`).",
      paramLabel = "<FILE>")
  private Path enclavePublicKeyFile;

  @Option(
      names = "--dev-master-key-file",
      description =
          "File with the master key, for a bundle sealed with --platform=dev. The dev platform"
              + " has no KMS, so this command releases the data key itself.",
      paramLabel = "<FILE>")
  private Path devMasterKeyFile;

  @Option(
      names = "--wait-seconds",
      description =
          "How long to wait for the enclave signer to answer, at least 2 seconds"
              + " (default: ${DEFAULT-VALUE}).",
      paramLabel = "<SECONDS>")
  private int waitSeconds = 60;

  @Option(
      names = "--verify-key-policy",
      description =
          "First check that this principal cannot decrypt the data key without the enclave's"
              + " evidence (default: true for bundles sealed with AWS KMS; the dev platform has"
              + " no key policy).",
      paramLabel = "<BOOL>",
      arity = "1")
  private Boolean verifyKeyPolicy;

  @Option(
      names = "--response-timeout-seconds",
      description =
          "How long the enclave signer may take to load the keys of a large bundle. Every other"
              + " reply waits at most 40 seconds, or this long if it is shorter, except the first"
              + " status, which waits as long as --wait-seconds allows (default:"
              + " ${DEFAULT-VALUE}).",
      paramLabel = "<SECONDS>")
  private int responseTimeoutSeconds = (int) EnclaveClient.DEFAULT_PROVISIONING_TIMEOUT.toSeconds();

  @Option(
      names = "--Xdump-release-blob",
      description = "Write the key release answer to this file, for parser debugging.",
      paramLabel = "<FILE>",
      hidden = true)
  private Path dumpReleaseBlob;

  @Override
  int execute() throws Exception {
    final EnclaveAddress enclaveAddress = address(required(address, "--address=<ADDRESS>"));
    required(bundle, "--bundle=<FILE>");
    required(tlsKeyStoreFile, "--tls-keystore-file=<FILE>");
    required(tlsKeyStorePasswordFile, "--tls-keystore-password-file=<FILE>");
    required(enclavePublicKeyFile, "--enclave-public-key-file=<FILE>");
    final Duration wait = seconds(waitSeconds, "--wait-seconds", 0);
    final Duration responseTimeout =
        seconds(responseTimeoutSeconds, "--response-timeout-seconds", 1);
    // written only once every key is in: a path that cannot be written fails now, not after the
    // key release and every LOAD_KEYS
    EnclavePublicKeyFile.checkWritable(enclavePublicKeyFile);
    final KeyBundle keyBundle = KeyBundleFile.read(bundle);
    // any enclave key: the provisioner checks it against the attestation document
    final EnclaveTlsContexts.Provisioner tls =
        EnclaveTlsContexts.provisionerWithChain(tlsKeyStoreFile, tlsKeyStorePasswordFile);
    // the enclave checks this at LOAD_TRUST, after the key release
    checkTrustAcceptsClient(keyBundle, tls.clientChain());
    final boolean awsKms = keyBundle.dek().provider() == KeyBundle.Provider.AWS_KMS;
    final KeyProvisioner.Options options =
        new KeyProvisioner.Options(
            wait,
            responseTimeout,
            verifyKeyPolicy != null ? verifyKeyPolicy : awsKms,
            dumpReleaseBlob);
    try (KeyReleaseBroker broker = broker(keyBundle, awsKms);
        EnclaveClient client =
            EnclaveClient.create(
                enclaveAddress, tls.context(), new EnclaveClient.Options(1, CONNECT_TIMEOUT))) {
      final KeyProvisioner.Result result =
          new KeyProvisioner(broker, client, options).provision(keyBundle);
      // only once every key is in: a failed provisioning leaves the file as it was
      EnclavePublicKeyFile.write(enclavePublicKeyFile, result.enclavePublicKey());
      final String held =
          result.enclaveKeyCount().isPresent()
              ? "the enclave holds " + result.enclaveKeyCount().getAsLong() + " keys"
              : "the enclave did not report its key count";
      out()
          .printf(
              "Provisioned %s: %d loaded, %d duplicates, %d rejected of %d; %s; the enclave's TLS"
                  + " public key is in %s%n",
              bundle,
              result.counts().loaded(),
              result.counts().duplicates(),
              result.counts().rejected(),
              keyBundle.keys().size(),
              held,
              enclavePublicKeyFile);
      return 0;
    }
  }

  /**
   * Fails unless the enclave would install the bundle's trust certificate for {@code clientChain},
   * by the rules it applies at {@code LOAD_TRUST}.
   */
  private void checkTrustAcceptsClient(
      final KeyBundle keyBundle, final X509Certificate[] clientChain) {
    final X509Certificate trust;
    try {
      trust =
          (X509Certificate)
              CertificateFactory.getInstance("X.509")
                  .generateCertificate(new ByteArrayInputStream(keyBundle.trust().certificate()));
    } catch (final CertificateException e) {
      throw new IllegalArgumentException(
          "The trust certificate in " + bundle + " does not parse", e);
    }
    final String rejection = new TrustRules(trust).clientRejection(clientChain, Instant.now());
    if (rejection != null) {
      throw new IllegalArgumentException(
          "The enclave would refuse the trust certificate in "
              + bundle
              + " for the client certificate in "
              + tlsKeyStoreFile
              + ": "
              + rejection);
    }
  }

  /** The region comes from the bundle's KMS key, so it cannot disagree with the key. */
  private KeyReleaseBroker broker(final KeyBundle keyBundle, final boolean awsKms)
      throws IOException {
    if (awsKms) {
      rejectIfGiven(devMasterKeyFile, "--dev-master-key-file", "for a bundle sealed with AWS KMS");
      return AwsKmsKeyReleaseBroker.forRelease(keyBundle.dek());
    }
    return devBroker(devMasterKeyFile, "for a bundle sealed with --platform=dev");
  }
}
