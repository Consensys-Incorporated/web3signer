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
import tech.pegasys.web3signer.enclave.protocol.Messages.PublicKeysRequest;
import tech.pegasys.web3signer.enclave.protocol.Messages.UnwrapDekRequest;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.signer.dev.DevEvidenceProvider;
import tech.pegasys.web3signer.enclave.transport.Connection;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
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
    serve(context, trusted, PKI.client().certificate(), () -> {}, connection);
  }

  private void serve(
      final SignerContext context,
      final boolean trusted,
      final X509Certificate client,
      final Runnable closeOtherUntrustedConnections,
      final ScriptedConnection connection)
      throws IOException {
    new ConnectionHandler(
            connection,
            context,
            new X509Certificate[] {client},
            trusted,
            closeOtherUntrustedConnections,
            watchdog)
        .run();
  }

  /** The answers written to {@code connection}. */
  private static List<Frame> answers(final ScriptedConnection connection) throws IOException {
    final ByteArrayInputStream written = new ByteArrayInputStream(connection.out.toByteArray());
    final Connection reader =
        new Connection() {
          @Override
          public int read(final byte[] buffer, final int offset, final int length) {
            return written.read(buffer, offset, length);
          }

          @Override
          public void write(final byte[] buffer, final int offset, final int length) {}

          @Override
          public void close() {}
        };
    final List<Frame> answers = new ArrayList<>();
    while (written.available() > 0) {
      answers.add(Frames.readResponse(reader));
    }
    return answers;
  }

  /**
   * A resumed TLS session skips the handshake's check of the client certificate: the handler checks
   * it again before it serves a trusted connection.
   */
  @Test
  void aTrustedConnectionWhoseClientTheTrustCertificateRefusesIsNotServed() throws Exception {
    final SignerContext context = context(new DevEvidenceProvider());
    final byte[] dek = TestEnvelopes.randomBytes(32);
    context
        .trust()
        .load(
            TestEnvelopes.sealTrust(dek, PKI.ca()),
            dek,
            new X509Certificate[] {PKI.client().certificate()});
    final Frame status = new Frame(1, Protocol.STATUS, Messages.encodeStatusRequest());

    final ScriptedConnection refused = new ScriptedConnection(status, status);
    serve(context, true, PKI.selfSigned("another client").certificate(), () -> {}, refused);
    assertThat(refused.out.size()).isZero();

    final ScriptedConnection accepted = new ScriptedConnection(status, status);
    serve(context, true, accepted);
    assertThat(answers(accepted)).hasSize(2);
  }

  /**
   * The other untrusted connections are closed before the installer's answer goes out, and the
   * installer goes on as a trusted connection.
   */
  @Test
  void theInstallClosesTheOtherUntrustedConnectionsBeforeItsAnswerAndTrustsTheInstaller()
      throws Exception {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    final SignerContext context =
        SignerContext.create(
            BlstTestLibrary.blst(),
            new DevEvidenceProvider(),
            Map.of(Protocol.BLOB_FORMAT_CMS, (key, blob) -> dek.clone()),
            Protocol.PLATFORM_DEV,
            "test");
    final ScriptedConnection installer =
        new ScriptedConnection(
            new Frame(1, Protocol.GET_EVIDENCE, Messages.encodeNonce(new byte[0])),
            new Frame(
                2,
                Protocol.UNWRAP_DEK,
                Messages.encodeUnwrapDekRequest(
                    new UnwrapDekRequest(Protocol.BLOB_FORMAT_CMS, new byte[] {1}))),
            new Frame(
                3,
                Protocol.LOAD_TRUST,
                Messages.encodeLoadTrustRequest(TestEnvelopes.sealTrust(dek, PKI.ca()))),
            new Frame(4, Protocol.STATUS, Messages.encodeStatusRequest()),
            new Frame(
                5,
                Protocol.GET_PUBLIC_KEYS,
                Messages.encodePublicKeysRequest(new PublicKeysRequest(0, 10))));
    final List<Integer> writtenAtSweep = new ArrayList<>();

    serve(
        context,
        false,
        PKI.client().certificate(),
        () -> writtenAtSweep.add(installer.out.size()),
        installer);

    final List<Frame> answers = answers(installer);
    assertThat(answers).extracting(Frame::requestId).containsExactly(1, 2, 3, 4, 5);
    assertThat(answers.get(2).kind()).isEqualTo(Protocol.OK);
    // trusted now: a key call gets past the trust check, to the signer that holds no keys yet
    assertThat(answers.get(4).kind()).isEqualTo(Protocol.NOT_INITIALIZED);
    assertThat(Messages.decodeErrorMessage(answers.get(4).body()))
        .isEqualTo("no LOAD_KEYS answered OK since the start");
    final int beforeLoadTrust =
        2 * Frames.HEADER_SIZE + answers.get(0).body().length + answers.get(1).body().length;
    assertThat(writtenAtSweep).containsExactly(beforeLoadTrust);
  }

  @Test
  void aConnectionOpenedBeforeTheInstallIsClosedAtItsNextRequestWithoutAnAnswer() throws Exception {
    final SignerContext context = context(new DevEvidenceProvider());
    final byte[] dek = TestEnvelopes.randomBytes(32);
    context
        .trust()
        .load(
            TestEnvelopes.sealTrust(dek, PKI.ca()),
            dek,
            new X509Certificate[] {PKI.client().certificate()});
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

  @Test
  void anEvidenceRequestWhileAnotherRunsIsRefused() throws IOException, InterruptedException {
    final CountDownLatch firstStarted = new CountDownLatch(1);
    final CountDownLatch releaseFirst = new CountDownLatch(1);
    final AtomicBoolean first = new AtomicBoolean(true);
    // the first request waits inside the evidence call until released; later ones do not
    final EvidenceProvider held =
        new EvidenceProvider() {
          @Override
          public int type() {
            return Protocol.EVIDENCE_DEV;
          }

          @Override
          public byte[] evidence(
              final byte[] releaseKeySpki, final byte[] channelKeySpki, final byte[] nonce) {
            if (first.getAndSet(false)) {
              firstStarted.countDown();
              try {
                releaseFirst.await(10, TimeUnit.SECONDS);
              } catch (final InterruptedException e) {
                Thread.currentThread().interrupt();
              }
            }
            return releaseKeySpki.clone();
          }
        };
    final SignerContext context = context(held);
    final Frame evidenceRequest =
        new Frame(1, Protocol.GET_EVIDENCE, Messages.encodeNonce(new byte[0]));
    final ScriptedConnection running = new ScriptedConnection(evidenceRequest);
    final Thread runningThread =
        Thread.ofPlatform()
            .start(
                () -> {
                  try {
                    serve(context, false, running);
                  } catch (final IOException e) {
                    throw new UncheckedIOException(e);
                  }
                });
    try {
      assertThat(firstStarted.await(10, TimeUnit.SECONDS)).isTrue();
      final ScriptedConnection meanwhile = new ScriptedConnection(evidenceRequest);
      serve(context, false, meanwhile);
      final Frame refused = answers(meanwhile).get(0);
      assertThat(refused.kind()).isEqualTo(Protocol.RESOURCE_UNAVAILABLE);
      assertThat(Messages.decodeErrorMessage(refused.body()))
          .isEqualTo(
              "another GET_EVIDENCE is running: another process is provisioning or talking to"
                  + " this enclave");
    } finally {
      releaseFirst.countDown();
      runningThread.join(10_000);
    }
    assertThat(answers(running).get(0).kind()).isEqualTo(Protocol.OK);

    // once the first one answered, the next one gets evidence
    final ScriptedConnection after = new ScriptedConnection(evidenceRequest);
    serve(context, false, after);
    assertThat(answers(after).get(0).kind()).isEqualTo(Protocol.OK);
  }
}
