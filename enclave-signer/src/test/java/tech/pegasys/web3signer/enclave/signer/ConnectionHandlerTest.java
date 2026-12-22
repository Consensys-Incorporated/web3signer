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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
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

    /** The first answer the handler wrote. */
    Frame response() throws IOException {
      final ByteArrayInputStream written = new ByteArrayInputStream(out.toByteArray());
      return Frames.readResponse(
          new Connection() {
            @Override
            public int read(final byte[] buffer, final int offset, final int length) {
              return written.read(buffer, offset, length);
            }

            @Override
            public void write(final byte[] buffer, final int offset, final int length) {
              throw new UnsupportedOperationException();
            }

            @Override
            public void close() {}
          });
    }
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
    final SignerContext context =
        SignerContext.create(
            BlstTestLibrary.blst(), stuck, Map.of(), Protocol.PLATFORM_DEV, "test");
    final ScriptedConnection connection =
        new ScriptedConnection(
            new Frame(1, Protocol.GET_EVIDENCE, Messages.encodeNonce(new byte[0])));
    new ConnectionHandler(connection, context, watchdog).run();
    assertThat(halts).containsExactly(Watchdog.HALT_STATUS);
    assertThat(connection.out.size()).isGreaterThan(Frames.HEADER_SIZE);

    // once the connection ended, nothing halts
    halts.clear();
    clock.addAndGet(Duration.ofHours(1).toNanos());
    watchdog.check();
    assertThat(halts).isEmpty();
  }

  @Test
  void aPeerThatDoesNotReadDoesNotHaltTheSigner() throws IOException {
    final SignerContext context =
        SignerContext.create(
            BlstTestLibrary.blst(),
            new DevEvidenceProvider(),
            Map.of(),
            Protocol.PLATFORM_DEV,
            "test");
    final ScriptedConnection connection =
        new ScriptedConnection(new Frame(1, Protocol.STATUS, Messages.encodeStatusRequest()));
    connection.beforeWrite =
        () -> {
          clock.addAndGet(Duration.ofMinutes(10).toNanos());
          watchdog.check();
        };
    new ConnectionHandler(connection, context, watchdog).run();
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
    final SignerContext context =
        SignerContext.create(BlstTestLibrary.blst(), held, Map.of(), Protocol.PLATFORM_DEV, "test");
    final Frame evidenceRequest =
        new Frame(1, Protocol.GET_EVIDENCE, Messages.encodeNonce(new byte[0]));
    final ScriptedConnection running = new ScriptedConnection(evidenceRequest);
    final Thread runningThread =
        Thread.ofPlatform()
            .start(
                () -> {
                  try {
                    new ConnectionHandler(running, context, watchdog).run();
                  } catch (final IOException e) {
                    throw new UncheckedIOException(e);
                  }
                });
    try {
      assertThat(firstStarted.await(10, TimeUnit.SECONDS)).isTrue();
      final ScriptedConnection meanwhile = new ScriptedConnection(evidenceRequest);
      new ConnectionHandler(meanwhile, context, watchdog).run();
      final Frame refused = meanwhile.response();
      assertThat(refused.kind()).isEqualTo(Protocol.RESOURCE_UNAVAILABLE);
      assertThat(Messages.decodeErrorMessage(refused.body()))
          .isEqualTo(
              "another GET_EVIDENCE is running: another process is provisioning or talking to"
                  + " this enclave");
    } finally {
      releaseFirst.countDown();
      runningThread.join(10_000);
    }
    assertThat(running.response().kind()).isEqualTo(Protocol.OK);

    // once the first one answered, the next one gets evidence
    final ScriptedConnection after = new ScriptedConnection(evidenceRequest);
    new ConnectionHandler(after, context, watchdog).run();
    assertThat(after.response().kind()).isEqualTo(Protocol.OK);
  }
}
