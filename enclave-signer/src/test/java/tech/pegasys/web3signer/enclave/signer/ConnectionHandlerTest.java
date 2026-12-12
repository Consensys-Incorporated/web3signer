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

import tech.pegasys.web3signer.enclave.protocol.Frames;
import tech.pegasys.web3signer.enclave.protocol.Frames.Frame;
import tech.pegasys.web3signer.enclave.protocol.Messages;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.signer.dev.DevEvidenceProvider;
import tech.pegasys.web3signer.enclave.transport.Connection;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

/** The handler on a scripted connection, for what a real one cannot time. */
class ConnectionHandlerTest {
  private static final TestChannelPki PKI = TestChannelPki.shared();

  private final AtomicLong clock = new AtomicLong();
  private final List<Integer> halts = new ArrayList<>();
  private final Watchdog watchdog = new Watchdog(clock::get, halts::add);

  /** A connection whose peer sent {@code requests} and then closed; it records the answers. */
  private static final class ScriptedConnection implements Connection {
    private final ByteArrayInputStream in;
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    // runs before each write, as a peer that is slow to read
    private Runnable beforeWrite = () -> {};

    ScriptedConnection(final Frame... requests) throws IOException {
      final ByteArrayOutputStream script = new ByteArrayOutputStream();
      final Connection writer =
          new Connection() {
            @Override
            public int read(final byte[] buffer, final int offset, final int length) {
              return -1;
            }

            @Override
            public void write(final byte[] buffer, final int offset, final int length) {
              script.write(buffer, offset, length);
            }

            @Override
            public void close() {}
          };
      for (final Frame request : requests) {
        Frames.write(writer, request);
      }
      in = new ByteArrayInputStream(script.toByteArray());
    }

    @Override
    public int read(final byte[] buffer, final int offset, final int length) {
      return in.read(buffer, offset, length);
    }

    @Override
    public void write(final byte[] buffer, final int offset, final int length) {
      beforeWrite.run();
      out.write(buffer, offset, length);
    }

    @Override
    public void close() {}
  }

  private SignerContext context(final EvidenceProvider evidence) {
    return SignerContext.create(
        BlstTestLibrary.blst(), evidence, Map.of(), Protocol.PLATFORM_DEV, "test");
  }

  private void serve(
      final SignerContext context, final boolean trusted, final ScriptedConnection connection)
      throws IOException {
    new ConnectionHandler(
            connection, context, PKI.client().certificate(), trusted, () -> {}, watchdog)
        .run();
  }

  @Test
  void aConnectionOpenedBeforeTheInstallIsClosedAtItsNextRequestWithoutAnAnswer() throws Exception {
    final SignerContext context = context(new DevEvidenceProvider());
    final byte[] dek = TestEnvelopes.randomBytes(32);
    context.trust().load(TestEnvelopes.sealTrust(dek, PKI.ca()), dek, PKI.client().certificate());
    final Frame status = new Frame(1, Protocol.STATUS, Messages.encodeStatusRequest());

    final ScriptedConnection untrusted = new ScriptedConnection(status, status);
    serve(context, false, untrusted);
    assertThat(untrusted.out.size()).isZero();

    final ScriptedConnection trusted = new ScriptedConnection(status, status);
    serve(context, true, trusted);
    assertThat(trusted.out.size()).isGreaterThan(2 * Frames.HEADER_SIZE);
  }

  @Test
  void aStuckRequestHaltsTheSigner() throws IOException {
    // evidence that takes 31 s, during which the watchdog looks
    final EvidenceProvider stuck =
        new EvidenceProvider() {
          @Override
          public int type() {
            return Protocol.EVIDENCE_DEV;
          }

          @Override
          public byte[] evidence(
              final byte[] releaseKeySpki, final byte[] channelKeySpki, final byte[] nonce) {
            clock.addAndGet(Duration.ofSeconds(31).toNanos());
            watchdog.check();
            return releaseKeySpki.clone();
          }
        };
    serve(
        context(stuck),
        false,
        new ScriptedConnection(
            new Frame(1, Protocol.GET_EVIDENCE, Messages.encodeNonce(new byte[0]))));
    assertThat(halts).containsExactly(Watchdog.HALT_STATUS);

    // once the connection ended, nothing halts
    halts.clear();
    clock.addAndGet(Duration.ofHours(1).toNanos());
    watchdog.check();
    assertThat(halts).isEmpty();
  }

  @Test
  void aPeerThatDoesNotReadDoesNotHaltTheSigner() throws IOException {
    final SignerContext context = context(new DevEvidenceProvider());
    final ScriptedConnection connection =
        new ScriptedConnection(new Frame(1, Protocol.STATUS, Messages.encodeStatusRequest()));
    connection.beforeWrite =
        () -> {
          clock.addAndGet(Duration.ofMinutes(10).toNanos());
          watchdog.check();
        };
    serve(context, false, connection);
    assertThat(halts).isEmpty();
    assertThat(connection.out.size()).isGreaterThan(Frames.HEADER_SIZE);
  }
}
