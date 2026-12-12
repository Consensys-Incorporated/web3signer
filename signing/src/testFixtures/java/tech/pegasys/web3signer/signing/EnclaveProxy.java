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
package tech.pegasys.web3signer.signing;

import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * A TCP proxy on {@code tcp:127.0.0.1:<free port>} that forwards each connection to the current
 * target, as the vsock proxy in front of an enclave: an enclave signer that restarts, or something
 * else that answers in its place, keeps the address Web3Signer connects to. While there is no
 * target, connections are closed at once.
 */
public final class EnclaveProxy implements AutoCloseable {
  private final ServerSocket server;
  private final Thread acceptThread;
  private final Set<Socket> sockets = ConcurrentHashMap.newKeySet();
  private volatile EnclaveAddress.TcpAddress target;

  public EnclaveProxy() {
    try {
      server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
    } catch (final IOException e) {
      throw new UncheckedIOException(e);
    }
    acceptThread = Thread.ofPlatform().daemon(true).start(this::acceptLoop);
  }

  /** The address to connect to. */
  public EnclaveAddress address() {
    return EnclaveAddress.tcp("127.0.0.1", server.getLocalPort());
  }

  /**
   * Forwards new connections to {@code newTarget}, or refuses them for null, and drops the open
   * ones, as a restarted enclave does.
   */
  public void target(final EnclaveAddress newTarget) {
    target = (EnclaveAddress.TcpAddress) newTarget;
    dropConnections();
  }

  /**
   * Forwards new connections to {@code newTarget} and keeps the open ones to the old target, as TCP
   * forwarding to another enclave does.
   */
  public void forwardNewConnections(final EnclaveAddress newTarget) {
    target = (EnclaveAddress.TcpAddress) newTarget;
  }

  /** Closes every forwarded connection. */
  public void dropConnections() {
    sockets.forEach(EnclaveProxy::closeQuietly);
    sockets.clear();
  }

  private void acceptLoop() {
    while (true) {
      final Socket client;
      try {
        client = server.accept();
      } catch (final IOException e) {
        return;
      }
      final EnclaveAddress.TcpAddress current = target;
      if (current == null) {
        closeQuietly(client);
        continue;
      }
      final Socket upstream;
      try {
        upstream = new Socket();
        upstream.connect(
            new InetSocketAddress(current.host(), current.port()),
            (int) Duration.ofSeconds(5).toMillis());
      } catch (final IOException e) {
        closeQuietly(client);
        continue;
      }
      sockets.add(client);
      sockets.add(upstream);
      pump(client, upstream);
      pump(upstream, client);
    }
  }

  private void pump(final Socket from, final Socket to) {
    Thread.ofPlatform()
        .daemon(true)
        .start(
            () -> {
              try (InputStream in = from.getInputStream();
                  OutputStream out = to.getOutputStream()) {
                in.transferTo(out);
              } catch (final IOException e) {
                // one side closed
              } finally {
                closeQuietly(from);
                closeQuietly(to);
                sockets.remove(from);
                sockets.remove(to);
              }
            });
  }

  private static void closeQuietly(final Socket socket) {
    try {
      socket.close();
    } catch (final IOException e) {
      // already closed
    }
  }

  /** Stops listening and drops every forwarded connection. */
  @Override
  public void close() {
    try {
      server.close();
      acceptThread.join(Duration.ofSeconds(5));
    } catch (final IOException e) {
      // already closed
    } catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
    }
    dropConnections();
  }
}
