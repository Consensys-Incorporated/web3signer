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
package tech.pegasys.web3signer.enclave.signer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.signer.EnclaveSignerApp.Arguments;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;

import java.nio.file.Path;

import org.junit.jupiter.api.Test;

class EnclaveSignerAppTest {
  private static final String PLATFORM = "--platform=dev";
  private static final String LISTEN = "--listen=tcp:127.0.0.1:0";
  private static final String BLST = "--blst-library=/lib/libblst.so";

  @Test
  void parsesTheThreeOptionsInAnyOrder() {
    final Arguments arguments = Arguments.parse(new String[] {BLST, PLATFORM, LISTEN});

    assertThat(arguments.platform()).isEqualTo(Protocol.PLATFORM_DEV);
    assertThat(arguments.listen()).isEqualTo(EnclaveAddress.parseListen("tcp:127.0.0.1:0"));
    assertThat(arguments.blstLibrary()).isEqualTo(Path.of("/lib/libblst.so"));
  }

  @Test
  void aMissingOptionIsRefused() {
    assertThatThrownBy(() -> Arguments.parse(new String[] {PLATFORM, LISTEN}))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("Usage")
        .hasMessageContaining("[listen, platform]");
    assertThatThrownBy(() -> Arguments.parse(new String[] {}))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("Usage");
  }

  @Test
  void anUnknownOptionIsRefused() {
    assertThatThrownBy(
            () -> Arguments.parse(new String[] {PLATFORM, LISTEN, BLST, "--max-connections=8"}))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("Usage")
        .hasMessageContaining("max-connections");
  }

  @Test
  void aRepeatedOptionIsRefusedInsteadOfTakingTheLastValue() {
    assertThatThrownBy(
            () -> Arguments.parse(new String[] {PLATFORM, LISTEN, BLST, "--platform=aws-nitro"}))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Repeated option: --platform");
  }

  @Test
  void anArgumentThatIsNotAnOptionWithAValueIsRefused() {
    assertThatThrownBy(() -> Arguments.parse(new String[] {PLATFORM, LISTEN, BLST, "dev"}))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Unexpected argument: dev");
    assertThatThrownBy(() -> Arguments.parse(new String[] {PLATFORM, LISTEN, BLST, "--verbose"}))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Unexpected argument: --verbose");
  }

  @Test
  void aBadPlatformOrAddressIsRefused() {
    assertThatThrownBy(() -> Arguments.parse(new String[] {"--platform=gcp", LISTEN, BLST}))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(
            () -> Arguments.parse(new String[] {PLATFORM, "--listen=tcp:127.0.0.1:x", BLST}))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> Arguments.parse(new String[] {PLATFORM, "--listen=vsock:0", BLST}))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
