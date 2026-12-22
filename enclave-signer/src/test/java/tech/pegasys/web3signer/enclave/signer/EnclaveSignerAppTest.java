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

import tech.pegasys.web3signer.enclave.protocol.Frames;
import tech.pegasys.web3signer.enclave.protocol.Frames.Frame;
import tech.pegasys.web3signer.enclave.protocol.Messages;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.signer.EnclaveSignerApp.Arguments;
import tech.pegasys.web3signer.enclave.signer.aws.NsmEvidenceProvider;
import tech.pegasys.web3signer.enclave.signer.dev.DevEvidenceProvider;
import tech.pegasys.web3signer.enclave.transport.Connection;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;
import tech.pegasys.web3signer.enclave.transport.Tls;
import tech.pegasys.web3signer.enclave.transport.TlsConnection;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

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
  void aMissingOrUnknownOptionIsRefused() {
    assertThatThrownBy(() -> Arguments.parse(new String[] {PLATFORM, LISTEN}))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("Usage")
        .hasMessageContaining("[listen, platform]");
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
    assertThatThrownBy(() -> Arguments.parse(new String[] {PLATFORM, LISTEN, BLST, "platform=dev"}))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Unexpected argument: platform=dev");
    assertThatThrownBy(() -> Arguments.parse(new String[] {PLATFORM, LISTEN, BLST, "--verbose"}))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Unexpected argument: --verbose");
  }

  @Test
  void anUnknownPlatformIsRefused() {
    assertThatThrownBy(() -> Arguments.parse(new String[] {"--platform=gcp", LISTEN, BLST}))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void eachPlatformGetsItsEvidenceProvider() {
    final EvidenceProvider dev = EnclaveSignerApp.evidenceProviderFor(Protocol.PLATFORM_DEV);
    assertThat(dev).isInstanceOf(DevEvidenceProvider.class);
    assertThat(dev.type()).isEqualTo(Protocol.EVIDENCE_DEV);

    // the constructor only links open/ioctl/close: /dev/nsm is opened per evidence request
    final EvidenceProvider nitro =
        EnclaveSignerApp.evidenceProviderFor(Protocol.PLATFORM_AWS_NITRO);
    assertThat(nitro).isInstanceOf(NsmEvidenceProvider.class);
    assertThat(nitro.type()).isEqualTo(Protocol.EVIDENCE_AWS_NITRO);
  }

  @Test
  void anUnknownPlatformHasNoEvidenceProvider() {
    assertThatThrownBy(() -> EnclaveSignerApp.evidenceProviderFor(7))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Unsupported platform: platform-7");
  }

  @Test
  void theStartedSignerHaltsWhenARequestIsStuck() throws IOException, InterruptedException {
    final CountDownLatch evidenceRequested = new CountDownLatch(1);
    final CountDownLatch releaseEvidence = new CountDownLatch(1);
    final EvidenceProvider stuck =
        new EvidenceProvider() {
          @Override
          public int type() {
            return Protocol.EVIDENCE_DEV;
          }

          @Override
          public byte[] evidence(
              final byte[] releaseKeySpki, final byte[] channelKeySpki, final byte[] nonce) {
            evidenceRequested.countDown();
            try {
              releaseEvidence.await(10, TimeUnit.SECONDS);
            } catch (final InterruptedException e) {
              Thread.currentThread().interrupt();
            }
            return releaseKeySpki.clone();
          }
        };
    final AtomicLong clock = new AtomicLong();
    final CountDownLatch halted = new CountDownLatch(1);
    // Runtime.halt would end the watchdog with the process; interrupting it ends its thread
    final Watchdog watchdog =
        new Watchdog(
            clock::get,
            status -> {
              halted.countDown();
              Thread.currentThread().interrupt();
            });
    try (SignerServer server =
            EnclaveSignerApp.start(
                EnclaveSignerApp.createContext(
                    BlstTestLibrary.blst(), stuck, Protocol.PLATFORM_DEV),
                EnclaveAddress.parseListen("tcp:127.0.0.1:0"),
                watchdog);
        Connection connection =
            TlsConnection.handshake(
                server.address().connect(5000, 10_000),
                Tls.clientEngine(
                    TestChannelPki.shared().clientContext(TestChannelPki.shared().client())))) {
      try {
        Frames.write(
            connection, new Frame(1, Protocol.GET_EVIDENCE, Messages.encodeNonce(new byte[0])));
        assertThat(evidenceRequested.await(10, TimeUnit.SECONDS)).isTrue();
        clock.addAndGet(Duration.ofSeconds(31).toNanos());
        // the watchdog thread checks every second
        assertThat(halted.await(10, TimeUnit.SECONDS)).isTrue();
      } finally {
        releaseEvidence.countDown();
      }
    }
  }
}
