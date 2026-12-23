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

import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketException;
import java.nio.ByteBuffer;
import java.util.Optional;
import java.util.Set;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSession;

/**
 * TLS over a raw {@link Connection}, through an {@link SSLEngine}: vsock is not a {@link
 * java.net.Socket}, so {@link javax.net.ssl.SSLSocket} cannot be layered on it.
 *
 * <p>As for every {@link Connection}, one thread at a time reads and writes. A read that meets a
 * post-handshake message that needs an answer, such as a KeyUpdate, writes the answer itself; a
 * write sends what the engine queues behind its data, such as its own KeyUpdate. A read or write
 * that fails in TLS sends the engine's alert to the peer, and every later read and write fails too.
 * A peer that refuses this end's certificate gives a {@link CertificateRefusedException}, in the
 * handshake or, in TLS 1.3, in a read after it. {@link #close()} closes the raw connection only,
 * without a close_notify, since it may come from another thread; frames carry their length, so a
 * truncated stream surfaces as the end of the stream.
 */
public final class TlsConnection implements Connection {
  private static final ByteBuffer[] NOTHING = {ByteBuffer.allocate(0)};
  // the alerts by which a peer refuses this end's certificate; the JDK reports a received alert
  // only in the message of its SSLException
  private static final Set<String> CERTIFICATE_ALERTS =
      Set.of(
          "bad_certificate",
          "unsupported_certificate",
          "certificate_revoked",
          "certificate_expired",
          "certificate_unknown",
          "certificate_required");
  private static final String RECEIVED_ALERT = "Received fatal alert: ";

  private final Connection raw;
  private final SSLEngine engine;

  // netIn and netOut are kept ready to be filled; appIn is kept ready to be read
  private ByteBuffer netIn;
  private ByteBuffer netOut;
  private ByteBuffer appIn;
  private SSLException failure;

  private TlsConnection(final Connection raw, final SSLEngine engine) {
    this.raw = raw;
    this.engine = engine;
    final SSLSession session = engine.getSession();
    this.netIn = ByteBuffer.allocate(session.getPacketBufferSize());
    this.netOut = ByteBuffer.allocate(session.getPacketBufferSize());
    this.appIn = ByteBuffer.allocate(session.getApplicationBufferSize()).flip();
  }

  /**
   * Runs the TLS handshake of {@code engine} over {@code raw}. On any failure {@code raw} is
   * closed. A peer that closes or resets the connection before the handshake finishes gives a
   * {@link ConnectException}, which {@link EnclaveAddress#mayConnectLater} treats as transient: the
   * signer drops connections past its limit and while it restarts. A TLS alert stays an {@link
   * SSLException}, a {@link CertificateRefusedException} when it refuses this end's certificate;
   * when this end's engine fails the handshake, its alert goes to the peer before {@code raw} is
   * closed, so the peer gets an {@link SSLException} too.
   */
  public static TlsConnection handshake(final Connection raw, final SSLEngine engine)
      throws IOException {
    try {
      final TlsConnection connection = new TlsConnection(raw, engine);
      connection.runHandshake();
      return connection;
    } catch (final ConnectException e) {
      raw.close();
      throw e;
    } catch (final SocketException e) {
      // a TCP peer that drops the connection while data is in flight resets it
      raw.close();
      throw peerClosed(e);
    } catch (final IOException | RuntimeException e) {
      raw.close();
      throw e;
    }
  }

  private static ConnectException peerClosed(final Throwable cause) {
    final ConnectException e =
        new ConnectException("Peer closed the connection during the TLS handshake");
    e.initCause(cause);
    return e;
  }

  private void runHandshake() throws IOException {
    try {
      engine.beginHandshake();
      HandshakeStatus status = engine.getHandshakeStatus();
      while (status != HandshakeStatus.FINISHED && status != HandshakeStatus.NOT_HANDSHAKING) {
        if (status == HandshakeStatus.NEED_TASK) {
          status = runDelegatedTasks();
          continue;
        }
        final SSLEngineResult result =
            switch (status) {
              case NEED_WRAP -> wrap(NOTHING);
              case NEED_UNWRAP -> {
                final SSLEngineResult unwrapped = unwrap();
                if (unwrapped == null) {
                  throw peerClosed(null);
                }
                yield unwrapped;
              }
              default -> throw new SSLException("Unexpected TLS handshake status: " + status);
            };
        if (result.getStatus() == SSLEngineResult.Status.CLOSED) {
          throw new SSLException("TLS connection closed during the handshake");
        }
        status = result.getHandshakeStatus();
      }
    } catch (final SSLException e) {
      final SSLException reported = classified(e);
      sendPendingAlert(reported);
      throw reported;
    }
  }

  /**
   * {@code e} as a {@link CertificateRefusedException} when the peer refused this end's
   * certificate.
   */
  private static SSLException classified(final SSLException e) {
    for (Throwable cause = e; cause != null; cause = cause.getCause()) {
      final String message = cause.getMessage();
      final int received = message == null ? -1 : message.indexOf(RECEIVED_ALERT);
      if (cause instanceof SSLException
          && received >= 0
          && CERTIFICATE_ALERTS.contains(message.substring(received + RECEIVED_ALERT.length()))) {
        return e instanceof CertificateRefusedException
            ? e
            : new CertificateRefusedException(e.getMessage(), e);
      }
    }
    return e;
  }

  /**
   * Sends what the engine still holds after a failure, such as its fatal alert, so that the peer
   * learns why the connection ended. Best effort: a failure to send is added to {@code error}.
   */
  private void sendPendingAlert(final SSLException error) {
    try {
      while (!engine.isOutboundDone()) {
        if (wrap(NOTHING).bytesProduced() == 0) {
          return;
        }
      }
    } catch (final IOException | RuntimeException e) {
      error.addSuppressed(e);
    }
  }

  /** Remembers a TLS failure for later reads and writes, and sends the engine's alert. */
  private SSLException failed(final SSLException e) {
    failure = classified(e);
    sendPendingAlert(failure);
    return failure;
  }

  /** After a TLS failure the engine is closed for good: a read would see a clean end of stream. */
  private void checkNotFailed() throws SSLException {
    if (failure != null) {
      final String message = "The TLS connection failed earlier";
      throw failure instanceof CertificateRefusedException
          ? new CertificateRefusedException(message, failure)
          : new SSLException(message, failure);
    }
  }

  @Override
  public int read(final byte[] buffer, final int offset, final int length) throws IOException {
    checkNotFailed();
    if (length == 0) {
      return 0;
    }
    try {
      while (!appIn.hasRemaining()) {
        final SSLEngineResult result = unwrap();
        if (result == null || result.getStatus() == SSLEngineResult.Status.CLOSED) {
          return -1;
        }
        // post-handshake messages (NewSessionTicket, KeyUpdate) give no application bytes
        runPostHandshake(result.getHandshakeStatus());
      }
    } catch (final SSLException e) {
      throw failed(e);
    }
    final int n = Math.min(length, appIn.remaining());
    appIn.get(buffer, offset, n);
    return n;
  }

  @Override
  public void write(final byte[] buffer, final int offset, final int length) throws IOException {
    writeAll(new ByteBuffer[] {ByteBuffer.wrap(buffer, offset, length)});
  }

  @Override
  public void write(final byte[] head, final byte[] tail) throws IOException {
    writeAll(new ByteBuffer[] {ByteBuffer.wrap(head), ByteBuffer.wrap(tail)});
  }

  @Override
  public Optional<SSLSession> tlsSession() {
    return Optional.of(engine.getSession());
  }

  @Override
  public void close() {
    raw.close();
  }

  /**
   * Each wrap makes at most one record, which goes to the raw connection at once. What the engine
   * queues meanwhile, such as a KeyUpdate at its key usage limit, goes out before this returns.
   */
  private void writeAll(final ByteBuffer[] sources) throws IOException {
    checkNotFailed();
    try {
      while (hasRemaining(sources)) {
        final SSLEngineResult result = wrap(sources);
        if (result.getStatus() == SSLEngineResult.Status.CLOSED) {
          throw new SSLException("TLS connection closed");
        }
        if (result.bytesConsumed() == 0
            && result.bytesProduced() == 0
            && result.getHandshakeStatus() == HandshakeStatus.NEED_UNWRAP) {
          // Another wrap would make no progress either: the engine waits for the peer first. With
          // TLS 1.3 this does not happen after the handshake. Like any TLS failure it fails the
          // connection for good: part of the frame may have gone out, and a later write would
          // follow it with the start of another frame.
          throw new SSLException("TLS engine cannot write before it reads");
        }
        runPostHandshake(result.getHandshakeStatus());
      }
    } catch (final SSLException e) {
      throw failed(e);
    } catch (final IOException e) {
      // only a peer that has closed has sent all it will: reading that cannot block
      throw saysPeerClosed(e) ? alertOr(e) : e;
    }
  }

  /** Whether a failed write says that the peer has closed the connection. */
  private static boolean saysPeerClosed(final IOException writeFailure) {
    return writeFailure instanceof Vsock.ErrnoException vsock
        ? Vsock.peerClosed(vsock.errno())
        : writeFailure instanceof SocketException;
  }

  /**
   * The alert that a peer sent before it closed, in place of the write that its close cut short.
   * Over vsock a peer that refuses this end's certificate and closes at once fails the first write
   * with a broken pipe, while its alert waits unread. Without an alert, {@code writeFailure}.
   */
  private IOException alertOr(final IOException writeFailure) {
    try {
      SSLEngineResult result;
      do {
        // the connection is over: what the peer sent before its alert is of no use
        appIn.position(appIn.limit());
        result = unwrap();
        if (result != null && result.getHandshakeStatus() == HandshakeStatus.NEED_TASK) {
          runDelegatedTasks();
        }
      } while (result != null
          && result.getStatus() != SSLEngineResult.Status.CLOSED
          && result.bytesConsumed() > 0);
    } catch (final SSLException alert) {
      final SSLException reported = failed(alert);
      reported.addSuppressed(writeFailure);
      return reported;
    } catch (final IOException e) {
      writeFailure.addSuppressed(e);
    }
    return writeFailure;
  }

  /**
   * Runs the engine's post-handshake work: delegated tasks and the messages it has to send, such as
   * a KeyUpdate of its own or the answer to the peer's.
   */
  private void runPostHandshake(final HandshakeStatus initial) throws IOException {
    HandshakeStatus status = initial;
    while (true) {
      if (status == HandshakeStatus.NEED_TASK) {
        status = runDelegatedTasks();
      } else if (status == HandshakeStatus.NEED_WRAP) {
        final SSLEngineResult result = wrap(NOTHING);
        if (result.getStatus() == SSLEngineResult.Status.CLOSED) {
          return;
        }
        status = result.getHandshakeStatus();
      } else {
        return;
      }
    }
  }

  /** Wraps once and writes what the engine produced. */
  private SSLEngineResult wrap(final ByteBuffer[] sources) throws IOException {
    while (true) {
      netOut.clear();
      final SSLEngineResult result = engine.wrap(sources, netOut);
      switch (result.getStatus()) {
        case OK, CLOSED -> {
          flush();
          return result;
        }
        case BUFFER_OVERFLOW ->
            netOut =
                ByteBuffer.allocate(grownSize(netOut, engine.getSession().getPacketBufferSize()));
        default -> throw new SSLException("Unexpected TLS wrap status: " + result.getStatus());
      }
    }
  }

  private void flush() throws IOException {
    netOut.flip();
    if (netOut.hasRemaining()) {
      raw.write(netOut.array(), netOut.arrayOffset() + netOut.position(), netOut.remaining());
    }
    netOut.clear();
  }

  /**
   * Unwraps one record into {@code appIn}, reading from the raw connection as needed.
   *
   * @return the result, or null when the raw connection ended first
   */
  private SSLEngineResult unwrap() throws IOException {
    while (true) {
      netIn.flip();
      appIn.compact();
      final SSLEngineResult result;
      try {
        result = engine.unwrap(netIn, appIn);
      } finally {
        netIn.compact();
        appIn.flip();
      }
      switch (result.getStatus()) {
        case OK, CLOSED -> {
          return result;
        }
        case BUFFER_OVERFLOW -> appIn = grownApplicationBuffer();
        case BUFFER_UNDERFLOW -> {
          if (!netIn.hasRemaining()) {
            netIn = grownNetworkBuffer();
          }
          if (fill() < 0) {
            return null;
          }
        }
      }
    }
  }

  private int fill() throws IOException {
    final int n =
        raw.read(netIn.array(), netIn.arrayOffset() + netIn.position(), netIn.remaining());
    if (n > 0) {
      netIn.position(netIn.position() + n);
    }
    return n;
  }

  private ByteBuffer grownApplicationBuffer() throws SSLException {
    final ByteBuffer grown =
        ByteBuffer.allocate(grownSize(appIn, engine.getSession().getApplicationBufferSize()));
    grown.put(appIn);
    return grown.flip();
  }

  private ByteBuffer grownNetworkBuffer() throws SSLException {
    final ByteBuffer grown =
        ByteBuffer.allocate(grownSize(netIn, engine.getSession().getPacketBufferSize()));
    netIn.flip();
    grown.put(netIn);
    return grown;
  }

  /** The session's current size, which must exceed the buffer's: else growing cannot help. */
  private static int grownSize(final ByteBuffer buffer, final int sessionSize) throws SSLException {
    if (sessionSize <= buffer.capacity()) {
      throw new SSLException("TLS record larger than the session's buffer size");
    }
    return sessionSize;
  }

  private HandshakeStatus runDelegatedTasks() {
    Runnable task;
    while ((task = engine.getDelegatedTask()) != null) {
      task.run();
    }
    return engine.getHandshakeStatus();
  }

  private static boolean hasRemaining(final ByteBuffer[] buffers) {
    for (final ByteBuffer buffer : buffers) {
      if (buffer.hasRemaining()) {
        return true;
      }
    }
    return false;
  }
}
