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
package tech.pegasys.web3signer.enclave.transport;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import tech.pegasys.web3signer.enclave.protocol.Frames;
import tech.pegasys.web3signer.enclave.protocol.Frames.Frame;
import tech.pegasys.web3signer.enclave.protocol.Protocol;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

/**
 * Native vsock tests, Linux only except where marked. The fd I/O tests run on AF_UNIX socket pairs;
 * listen/connect tests need AF_VSOCK (Docker's default seccomp profile blocks it); round trips need
 * the loopback transport ({@code sudo modprobe vsock_loopback}).
 */
class VsockTest {
  private static final int LOOPBACK_CID = 1;
  private static final int EPERM = 1;
  private static final int ENODEV = 19;
  private static final int EAFNOSUPPORT = 97;

  private final Random random = new Random();

  /** Listens on a random port, or skips the test without AF_VSOCK support. */
  private Listener listen() throws IOException {
    try {
      return Vsock.listen(20_000 + random.nextInt(20_000));
    } catch (final Vsock.ErrnoException e) {
      // EPERM: a container's seccomp profile refuses AF_VSOCK
      Assumptions.assumeTrue(
          e.errno() != EAFNOSUPPORT && e.errno() != EPERM, "no AF_VSOCK support");
      throw e;
    }
  }

  /** Connects over the loopback CID, or skips the test without the loopback transport. */
  private static Connection connectLoopback(final Listener listener) throws IOException {
    try {
      return EnclaveAddress.vsock(
              LOOPBACK_CID, ((EnclaveAddress.VsockAddress) listener.address()).port())
          .connect(5000, 5000);
    } catch (final Vsock.ErrnoException e) {
      Assumptions.assumeTrue(
          e.errno() != Vsock.ENETUNREACH && e.errno() != ENODEV,
          "vsock loopback transport not loaded");
      throw e;
    }
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void framesRoundTripOverVsockLoopback() throws Exception {
    try (Listener listener = listen()) {
      final CompletableFuture<Void> server =
          CompletableFuture.runAsync(
              () -> {
                try (Connection connection = listener.accept()) {
                  for (int i = 0; i < 3; i++) {
                    final Frame request = Frames.readRequest(connection);
                    Frames.write(
                        connection, new Frame(request.requestId(), Protocol.OK, request.body()));
                  }
                } catch (final IOException e) {
                  throw new IllegalStateException(e);
                }
              });

      try (Connection client = connectLoopback(listener)) {
        final byte[] big = new byte[200_000];
        random.nextBytes(big);
        for (final byte[] body : new byte[][] {new byte[0], new byte[] {1, 2, 3}, big}) {
          Frames.write(client, new Frame(body.length, Protocol.LOAD_KEYS, body));
          final Frame echoed = Frames.readResponse(client);
          assertThat(echoed.requestId()).isEqualTo(body.length);
          assertThat(echoed.body()).isEqualTo(body);
        }
        server.get(10, TimeUnit.SECONDS);
        // the server closed its end: the next read reports the end of the stream
        assertThat(client.read(new byte[1], 0, 1)).isEqualTo(-1);
      }
    }
  }

  /**
   * The listener wakes every 200 ms to notice a close; the accepted socket must not keep that
   * timeout, or the enclave would drop every host connection that sits idle for 200 ms.
   */
  @Test
  @EnabledOnOs(OS.LINUX)
  void anAcceptedConnectionKeepsNoneOfTheListenersWakeUpTimeout() throws Exception {
    try (Listener listener = listen()) {
      final CompletableFuture<Connection> accepted =
          CompletableFuture.supplyAsync(
              () -> {
                try {
                  return listener.accept();
                } catch (final IOException e) {
                  throw new CompletionException(e);
                }
              });
      try (Connection client = connectLoopback(listener);
          Connection server = accepted.get(5, TimeUnit.SECONDS)) {
        final CompletableFuture<Integer> read =
            CompletableFuture.supplyAsync(
                () -> {
                  try {
                    return server.read(new byte[1], 0, 1);
                  } catch (final IOException e) {
                    throw new CompletionException(e);
                  }
                });
        Thread.sleep(600);
        assertThat(read).isNotDone();
        client.write(new byte[] {5}, 0, 1);
        assertThat(read.get(5, TimeUnit.SECONDS)).isEqualTo(1);
      }
    }
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void closeWakesABlockedAccept() throws Exception {
    final Listener listener = listen();
    final CompletableFuture<Connection> accepted =
        CompletableFuture.supplyAsync(
            () -> {
              try {
                return listener.accept();
              } catch (final IOException e) {
                throw new CompletionException(e);
              }
            });
    awaitInCall(((Vsock.VsockListener) listener)::inCall);
    listener.close();
    assertThatThrownBy(() -> accepted.get(5, TimeUnit.SECONDS))
        .cause()
        .isInstanceOf(SocketException.class)
        .hasMessage("Listener closed");
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void acceptOnAClosedListenerFails() throws Exception {
    final Listener listener = listen();
    listener.close();
    assertThatThrownBy(listener::accept)
        .isInstanceOf(SocketException.class)
        .hasMessage("Socket closed");
  }

  @Test
  @DisabledOnOs(OS.LINUX)
  void refusesOffLinux() {
    assertThatThrownBy(() -> Vsock.connect(16, 5000, 0, 0))
        .isInstanceOf(UnsupportedOperationException.class)
        .hasMessageStartingWith("vsock: addresses are only supported on Linux");
  }

  @Test
  void connectFailuresNameTheirErrno() {
    assertThat(new Vsock.ErrnoException("read", 4242)).hasMessage("read failed: errno 4242");
  }

  /**
   * The fd I/O of {@link Vsock} on a local stream socket pair: the same read, write, timeout and
   * end-of-stream paths as on vsock, runnable without a vsock transport.
   */
  @Test
  @EnabledOnOs(OS.LINUX)
  void fdIoOnALocalSocketPair() throws Throwable {
    final int[] fds = socketPair();
    final Connection left = new Vsock.VsockConnection(fds[0]);
    final Connection right = new Vsock.VsockConnection(fds[1]);
    try (left;
        right) {
      final byte[] big = new byte[300_000];
      random.nextBytes(big);
      final CompletableFuture<Void> writer =
          CompletableFuture.runAsync(
              () -> {
                try {
                  right.write(big, 0, big.length);
                } catch (final IOException e) {
                  throw new IllegalStateException(e);
                }
              });
      final byte[] received = new byte[big.length];
      left.readFully(received, 0, received.length);
      writer.get(10, TimeUnit.SECONDS);
      assertThat(received).isEqualTo(big);

      Vsock.setTimeouts(fds[0], 200);
      final long start = System.nanoTime();
      assertThatThrownBy(() -> left.read(new byte[1], 0, 1))
          .isInstanceOf(SocketTimeoutException.class);
      assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)).isBetween(150L, 2000L);

      right.close();
      assertThat(left.read(new byte[1], 0, 1)).isEqualTo(-1);
    }
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void writeToAPeerThatNeverReadsTimesOut() throws Throwable {
    final int[] fds = socketPair();
    try (Connection left = new Vsock.VsockConnection(fds[0]);
        Connection right = new Vsock.VsockConnection(fds[1])) {
      Vsock.setTimeouts(fds[0], 200);
      final byte[] chunk = new byte[1 << 20];
      assertTimeoutPreemptively(
          Duration.ofSeconds(10),
          () ->
              assertThatThrownBy(
                      () -> {
                        // fills the socket buffers, then blocks: the peer never reads
                        while (true) {
                          left.write(chunk, 0, chunk.length);
                        }
                      })
                  .isInstanceOf(SocketTimeoutException.class));
    }
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void closeWakesABlockedWriter() throws Throwable {
    final int[] fds = socketPair();
    final Vsock.VsockConnection left = new Vsock.VsockConnection(fds[0]);
    try (Connection right = new Vsock.VsockConnection(fds[1])) {
      // one call, far more than the socket buffers hold, so it stays in the call until closed
      final byte[] big = new byte[8 << 20];
      final CompletableFuture<Void> writer =
          CompletableFuture.runAsync(
              () -> {
                try {
                  left.write(big, 0, big.length);
                } catch (final IOException e) {
                  throw new CompletionException(e);
                }
              });
      awaitInCall(left::inCall);
      left.close();
      // EPIPE from the shutdown, not the "Socket closed" of a write that had not started
      assertThatThrownBy(() -> writer.get(5, TimeUnit.SECONDS))
          .hasCauseInstanceOf(Vsock.ErrnoException.class);
    }
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void aSecondThreadOnABusySocketIsRefused() throws Throwable {
    final int[] fds = socketPair();
    final Vsock.VsockConnection left = new Vsock.VsockConnection(fds[0]);
    try (Connection right = new Vsock.VsockConnection(fds[1])) {
      final CompletableFuture<Integer> reader =
          CompletableFuture.supplyAsync(
              () -> {
                try {
                  return left.read(new byte[1], 0, 1);
                } catch (final IOException e) {
                  throw new CompletionException(e);
                }
              });
      awaitInCall(left::inCall);
      assertThatThrownBy(() -> left.write(new byte[] {1}, 0, 1))
          .isInstanceOf(IllegalStateException.class)
          .hasMessage("vsock socket used by two threads at once");
      // the refused call leaves the reader's claim in place
      assertThat(left.inCall()).isTrue();
      assertThat(reader).isNotDone();
      left.close();
      assertThat(reader.get(5, TimeUnit.SECONDS)).isEqualTo(-1);
    }
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void aResetByThePeerReadsAsTheEndOfTheStream() throws Throwable {
    final int[] probeFds = socketPair();
    try (Connection probe = resetByThePeer(probeFds)) {
      // without the reset this test would only repeat the clean close of fdIoOnALocalSocketPair
      Assumptions.assumeTrue(
          socketError(probeFds[0]) == 104 /* ECONNRESET */, "kernel reports no reset");
    }
    final int[] fds = socketPair();
    try (Connection left = resetByThePeer(fds)) {
      assertThat(left.read(new byte[1], 0, 1)).isEqualTo(-1);
    }
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void closeWakesABlockedReader() throws Throwable {
    final int[] fds = socketPair();
    final Vsock.VsockConnection left = new Vsock.VsockConnection(fds[0]);
    try (Connection right = new Vsock.VsockConnection(fds[1])) {
      final CompletableFuture<Integer> reader =
          CompletableFuture.supplyAsync(
              () -> {
                try {
                  return left.read(new byte[1], 0, 1);
                } catch (final IOException e) {
                  throw new IllegalStateException(e);
                }
              });
      awaitInCall(left::inCall);
      left.close();
      assertThat(reader.get(5, TimeUnit.SECONDS)).isEqualTo(-1);
      assertThatThrownBy(() -> left.write(new byte[] {42}, 0, 1))
          .isInstanceOf(SocketException.class)
          .hasMessage("Socket closed");
    }
  }

  /** The connect timeout is set on the socket before connect, in the kernel's own units. */
  @Test
  @EnabledOnOs(OS.LINUX)
  void theConnectTimeoutReachesTheKernel() throws Throwable {
    final Linker linker = Linker.nativeLinker();
    final MethodHandle socket =
        linker.downcallHandle(
            linker.defaultLookup().find("socket").orElseThrow(),
            FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT));
    final MethodHandle getsockopt =
        linker.downcallHandle(
            linker.defaultLookup().find("getsockopt").orElseThrow(),
            FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS));
    final MethodHandle close =
        linker.downcallHandle(
            linker.defaultLookup().find("close").orElseThrow(),
            FunctionDescriptor.of(JAVA_INT, JAVA_INT));
    final int fd = (int) socket.invokeExact(40 /* AF_VSOCK */, 1 /* SOCK_STREAM */, 0);
    Assumptions.assumeTrue(fd >= 0, "no AF_VSOCK support");
    try (Arena arena = Arena.ofConfined()) {
      Vsock.setConnectTimeout(fd, 750);
      final MemorySegment timeval = arena.allocate(16, 8);
      final MemorySegment length = arena.allocate(JAVA_INT);
      length.set(JAVA_INT, 0, 16);
      final int rc =
          (int)
              getsockopt.invokeExact(
                  fd, 40, 6 /* SO_VM_SOCKETS_CONNECT_TIMEOUT */, timeval, length);
      assertThat(rc).isZero();
      final long millis = timeval.get(JAVA_LONG, 0) * 1000 + timeval.get(JAVA_LONG, 8) / 1000;
      // kept in clock ticks, so it can come back a few ms longer
      assertThat(millis).isBetween(750L, 760L);
    } finally {
      final int _ = (int) close.invokeExact(fd);
    }
  }

  /**
   * Waits until a call holds the descriptor. From then on a close shuts the socket down, which ends
   * the call the same way whether or not it has reached the syscall yet.
   */
  private static void awaitInCall(final BooleanSupplier inCall) throws InterruptedException {
    final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    while (!inCall.getAsBoolean()) {
      assertThat(System.nanoTime()).isLessThan(deadline);
      Thread.sleep(1);
    }
  }

  private static int[] socketPair() throws Throwable {
    final Linker linker = Linker.nativeLinker();
    final MethodHandle socketpair =
        linker.downcallHandle(
            linker.defaultLookup().find("socketpair").orElseThrow(),
            FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS));
    try (Arena arena = Arena.ofConfined()) {
      final MemorySegment fds = arena.allocate(JAVA_INT, 2);
      final int rc = (int) socketpair.invokeExact(1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0, fds);
      assertThat(rc).isZero();
      return new int[] {fds.getAtIndex(JAVA_INT, 0), fds.getAtIndex(JAVA_INT, 1)};
    }
  }

  /** Closes the right end with data unread, which AF_UNIX reports to the left as ECONNRESET. */
  private static Connection resetByThePeer(final int[] fds) throws IOException {
    final Connection left = new Vsock.VsockConnection(fds[0]);
    left.write(new byte[] {1}, 0, 1);
    new Vsock.VsockConnection(fds[1]).close();
    return left;
  }

  /** Reads and clears SO_ERROR. */
  private static int socketError(final int fd) throws Throwable {
    final Linker linker = Linker.nativeLinker();
    final MethodHandle getsockopt =
        linker.downcallHandle(
            linker.defaultLookup().find("getsockopt").orElseThrow(),
            FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS));
    try (Arena arena = Arena.ofConfined()) {
      final MemorySegment error = arena.allocate(JAVA_INT);
      final MemorySegment length = arena.allocate(JAVA_INT);
      length.set(JAVA_INT, 0, 4);
      final int rc =
          (int) getsockopt.invokeExact(fd, 1 /* SOL_SOCKET */, 4 /* SO_ERROR */, error, length);
      assertThat(rc).isZero();
      return error.get(JAVA_INT, 0);
    }
  }
}
