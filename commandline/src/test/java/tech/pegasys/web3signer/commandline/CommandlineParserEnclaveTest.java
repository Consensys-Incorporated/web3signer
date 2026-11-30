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
package tech.pegasys.web3signer.commandline;

import static org.assertj.core.api.Assertions.assertThat;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.commandline.CommandlineParserTest.MockEth2SubCommand;
import tech.pegasys.web3signer.enclave.host.FakeEnclaveSigner;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CommandlineParserEnclaveTest {
  private final StringWriter commandOutput = new StringWriter();
  private final StringWriter commandError = new StringWriter();
  private final FakeEnclaveSigner enclave = new FakeEnclaveSigner();
  private CommandlineParser parser;

  @TempDir Path dir;

  @BeforeEach
  void setup() {
    parser =
        new CommandlineParser(
            new MockWeb3SignerBaseCommand(),
            new PrintWriter(commandOutput, true),
            new PrintWriter(commandError, true),
            Collections.emptyMap());
    parser.registerSubCommands(new MockEth2SubCommand());
  }

  @AfterEach
  void stop() {
    enclave.close();
  }

  private String address() {
    return "--address=" + enclave.address();
  }

  private Path masterKeyFile() throws IOException {
    return Files.writeString(dir.resolve("master.hex"), "ab".repeat(32));
  }

  private Path sealDev(final List<BLSKeyPair> keys) throws IOException {
    final StringBuilder lines = new StringBuilder();
    keys.forEach(key -> lines.append(key.getSecretKey().toBytes().toHexString()).append('\n'));
    final Path raw = Files.writeString(dir.resolve("raw.txt"), lines);
    final Path bundle = dir.resolve("keys.bundle.json");
    assertThat(
            parser.parseCommandLine(
                "enclave",
                "seal",
                "--platform=dev",
                "--dev-master-key-file=" + masterKeyFile(),
                "--raw-keys-file=" + raw,
                "--output=" + bundle))
        .as(commandError.toString())
        .isZero();
    return bundle;
  }

  @Test
  void sealsProvisionsAndReportsTheKeys() throws IOException {
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(2);
    final Path bundle = sealDev(keys);
    assertThat(commandOutput.toString()).contains("Sealed 2 keys under dev into " + bundle);

    final int provisioned =
        parser.parseCommandLine(
            "enclave",
            "provision",
            address(),
            "--bundle=" + bundle,
            "--dev-master-key-file=" + masterKeyFile());
    assertThat(provisioned).as(commandError.toString()).isZero();
    assertThat(commandOutput.toString())
        .contains("0 duplicates, 0 rejected of 2; the enclave holds 2 keys");
    assertThat(keys).allMatch(enclave::holds);

    assertThat(parser.parseCommandLine("enclave", "status", address(), "--min-keys=2")).isZero();
    assertThat(commandOutput.toString()).contains("platform dev").contains("keys 2");
  }

  @Test
  void provisioningADevBundleWithTheKeyPolicyCheckFails() throws IOException {
    final Path bundle = sealDev(FakeEnclaveSigner.randomKeys(1));
    final int result =
        parser.parseCommandLine(
            "enclave",
            "provision",
            address(),
            "--bundle=" + bundle,
            "--dev-master-key-file=" + masterKeyFile(),
            "--verify-key-policy=true");
    assertThat(result).isEqualTo(1);
    assertThat(commandError.toString()).contains("it has no key policy to check");
    assertThat(enclave.keyCount()).isZero();
  }

  @Test
  void provisioningADevBundleNeedsTheMasterKey() throws IOException {
    final Path bundle = sealDev(FakeEnclaveSigner.randomKeys(1));
    final int result =
        parser.parseCommandLine("enclave", "provision", address(), "--bundle=" + bundle);
    assertThat(result).isNotZero();
    assertThat(commandError.toString())
        .contains("--dev-master-key-file is required for the dev platform");
  }

  @Test
  void sealForTheDevPlatformNeedsAMasterKey() {
    final int result =
        parser.parseCommandLine(
            "enclave", "seal", "--platform=dev", "--raw-keys-file=keys.txt", "--output=out.json");
    assertThat(result).isNotZero();
    assertThat(commandError.toString()).contains("--dev-master-key-file is required");
  }

  @Test
  void sealRefusesAnUnknownPlatform() {
    final int result =
        parser.parseCommandLine(
            "enclave", "seal", "--platform=sgx", "--raw-keys-file=keys.txt", "--output=out.json");
    assertThat(result).isNotZero();
    assertThat(commandError.toString()).contains("--platform: Unknown platform: sgx");
  }

  @Test
  void statusFailsWhenTooFewKeysAreLoaded() {
    final int result = parser.parseCommandLine("enclave", "status", address(), "--min-keys=1");
    assertThat(result).isEqualTo(1);
    assertThat(commandError.toString())
        .contains("Error: the enclave holds 0 keys, expected at least 1");
  }

  @Test
  void statusFailsWhenNothingListens() {
    final int result = parser.parseCommandLine("enclave", "status", "--address=tcp:127.0.0.1:1");
    assertThat(result).isEqualTo(1);
    assertThat(commandError.toString()).contains("Error:");
  }

  @Test
  void statusRefusesANegativeWait() {
    final int result = parser.parseCommandLine("enclave", "status", address(), "--wait-seconds=-1");
    assertThat(result).isNotZero();
    assertThat(commandError.toString()).contains("--wait-seconds must be at least 0, not -1");
  }
}
