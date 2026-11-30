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

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;

import picocli.CommandLine.Command;
import picocli.CommandLine.HelpCommand;
import picocli.CommandLine.Option;

@Command(
    name = "provision",
    description =
        "Load a key bundle into a running enclave signer: get the enclave's evidence, release"
            + " the data key to it, load the keys. Additive.",
    subcommands = {HelpCommand.class},
    mixinStandardHelpOptions = true)
public class EnclaveProvisionSubCommand extends EnclaveSubCommand.Tool {

  @Option(
      names = "--address",
      description = "Enclave signer address: vsock:<cid>:<port> or tcp:<host>:<port>.",
      paramLabel = "<ADDRESS>",
      required = true)
  private String address;

  @Option(
      names = "--bundle",
      description = "Key bundle file written by 'enclave seal'.",
      paramLabel = "<FILE>",
      required = true)
  private Path bundle;

  @Option(
      names = "--dev-master-key-file",
      description = "File with the master key the bundle was sealed with (dev platform).",
      paramLabel = "<FILE>")
  private Path devMasterKeyFile;

  @Option(
      names = "--wait-seconds",
      description =
          "How long to wait for the enclave signer to answer (default: ${DEFAULT-VALUE}).",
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
          "How long each provisioning response may take, for example while a key release waits"
              + " for approval (default: ${DEFAULT-VALUE}).",
      paramLabel = "<SECONDS>")
  private int responseTimeoutSeconds = 30;

  @Option(
      names = "--Xdump-release-blob",
      description = "Write the key release answer to this file, for parser debugging.",
      paramLabel = "<FILE>",
      hidden = true)
  private Path dumpReleaseBlob;

  @Override
  int execute() throws Exception {
    final Duration wait = seconds(waitSeconds, "--wait-seconds", 0);
    final Duration responseTimeout =
        seconds(responseTimeoutSeconds, "--response-timeout-seconds", 1);
    final KeyBundle keyBundle = KeyBundleFile.read(bundle);
    final boolean awsKms = keyBundle.dek().provider().equals(KeyBundle.Dek.PROVIDER_AWS_KMS);
    final KeyProvisioner.Options options =
        new KeyProvisioner.Options(
            wait,
            responseTimeout,
            verifyKeyPolicy != null ? verifyKeyPolicy : awsKms,
            dumpReleaseBlob);
    try (KeyReleaseBroker broker = broker(keyBundle, awsKms);
        EnclaveClient client =
            EnclaveClient.create(
                address(address, "--address"),
                new EnclaveClient.Options(1, EnclaveClient.DEFAULT_PROVISIONING_TIMEOUT))) {
      final KeyProvisioner.Result result =
          new KeyProvisioner(broker, client, options).provision(keyBundle);
      out()
          .printf(
              "Provisioned %s: %d loaded, %d duplicates, %d rejected of %d; the enclave holds %d"
                  + " keys%n",
              bundle,
              result.counts().loaded(),
              result.counts().duplicates(),
              result.counts().rejected(),
              result.bundleKeys(),
              result.enclaveKeyCount());
      return 0;
    }
  }

  /** The region comes from the bundle's KMS key, so it cannot disagree with the key. */
  private KeyReleaseBroker broker(final KeyBundle keyBundle, final boolean awsKms)
      throws IOException {
    return awsKms
        ? AwsKmsKeyReleaseBroker.forRelease(keyBundle.dek())
        : devBroker(devMasterKeyFile);
  }
}
