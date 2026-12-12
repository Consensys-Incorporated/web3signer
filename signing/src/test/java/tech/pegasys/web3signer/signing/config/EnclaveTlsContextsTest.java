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
package tech.pegasys.web3signer.signing.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import tech.pegasys.web3signer.enclave.transport.Connection;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.enclave.transport.Listener;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki.ClientFiles;
import tech.pegasys.web3signer.enclave.transport.Tls;
import tech.pegasys.web3signer.enclave.transport.TlsConnection;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EnclaveTlsContextsTest {
  private static final TestChannelPki PKI = TestChannelPki.shared();
  private static final ClientFiles FILES = PKI.clientFiles();

  @TempDir Path dir;

  private Listener listener;
  // the client certificate the last server saw, empty when the client presented none
  private CompletableFuture<Optional<X509Certificate>> clientSeen;

  @AfterEach
  void stop() {
    if (listener != null) {
      listener.close();
    }
  }

  /** Accepts one TLS connection with {@code server}, presenting its key, and keeps it. */
  private EnclaveAddress serveOnce(final SSLContext server) throws IOException {
    listener = EnclaveAddress.tcp("127.0.0.1", 0).listen();
    final Listener accepting = listener;
    final CompletableFuture<Optional<X509Certificate>> seen = new CompletableFuture<>();
    clientSeen = seen;
    CompletableFuture.runAsync(
        () -> {
          try {
            final Connection connection =
                TlsConnection.handshake(accepting.accept(), Tls.serverEngine(server));
            seen.complete(Tls.peerCertificate(connection.tlsSession().orElseThrow()));
          } catch (final IOException e) {
            // the client refused the key
            seen.completeExceptionally(e);
          }
        });
    return listener.address();
  }

  private static Connection connect(final EnclaveAddress address, final SSLContext client)
      throws IOException {
    return TlsConnection.handshake(address.connect(5000, 5000), Tls.clientEngine(client));
  }

  private Optional<X509Certificate> handshake(final SSLContext server, final SSLContext client)
      throws IOException {
    try (Connection connection = connect(serveOnce(server), client)) {
      return Tls.peerCertificate(connection.tlsSession().orElseThrow());
    } finally {
      listener.close();
    }
  }

  private static SSLContext webSigner(final PinnedEnclaveKey pinned) {
    return EnclaveTlsContexts.webSigner(FILES.keyStore(), FILES.keyStorePasswordFile(), pinned);
  }

  private static PinnedEnclaveKey pinned(final TestChannelPki pki) {
    return new PinnedEnclaveKey(pki.enclave().certificate().getPublicKey().getEncoded());
  }

  @Test
  void webSignerAcceptsThePinnedKeyAndPresentsTheClientCertificate() throws Exception {
    assertThat(handshake(PKI.enclaveContext(), webSigner(pinned(PKI))))
        .contains(PKI.enclave().certificate());
    assertThat(clientSeen.get(5, TimeUnit.SECONDS)).contains(PKI.client().certificate());
  }

  @Test
  void webSignerRefusesAnotherKey() {
    final SSLContext otherEnclave = TestChannelPki.create().enclaveContext();
    assertThatThrownBy(() -> handshake(otherEnclave, webSigner(pinned(PKI))))
        .isInstanceOf(SSLHandshakeException.class)
        .hasMessageContaining(
            "the enclave signer's TLS key differs from the key pinned when Web3Signer last"
                + " provisioned it: the enclave restarted and is not provisioned again yet, or"
                + " something else answered");
  }

  @Test
  void webSignerBeforeAnyPinSaysToProvisionFirst() {
    final String expected = "no enclave signer TLS key is pinned yet: provision the enclave first";
    assertThatThrownBy(() -> handshake(PKI.enclaveContext(), webSigner(new PinnedEnclaveKey())))
        .isInstanceOf(SSLHandshakeException.class)
        .hasMessageContaining(expected)
        // the loader and the health check log the root cause's message
        .rootCause()
        .hasMessage(expected);
  }

  @Test
  void webSignerLooksThePinUpAgainForEveryHandshake() throws IOException {
    final PinnedEnclaveKey pin = new PinnedEnclaveKey();
    final SSLContext client = webSigner(pin);
    pin.pin(PKI.enclave().certificate().getPublicKey().getEncoded());
    assertThat(handshake(PKI.enclaveContext(), client)).isPresent();

    // the enclave restarted with a new key, and was provisioned again
    final TestChannelPki restarted = TestChannelPki.create();
    assertThatThrownBy(() -> handshake(restarted.enclaveContext(), client))
        .isInstanceOf(SSLHandshakeException.class);
    pin.pin(restarted.enclave().certificate().getPublicKey().getEncoded());
    assertThat(handshake(restarted.enclaveContext(), client))
        .contains(restarted.enclave().certificate());
    assertThatThrownBy(() -> handshake(PKI.enclaveContext(), client))
        .isInstanceOf(SSLHandshakeException.class);
  }

  @Test
  void aPinnedKeyIsACopy() {
    final byte[] key = PKI.enclave().certificate().getPublicKey().getEncoded();
    final PinnedEnclaveKey pin = new PinnedEnclaveKey(key);
    key[key.length - 1] ^= 1;
    pin.get().orElseThrow()[0] ^= 1;
    assertThat(pin.get()).contains(PKI.enclave().certificate().getPublicKey().getEncoded());
  }

  @Test
  void provisionerPresentsItsCertificateAndAcceptsAnyEnclaveKey() throws Exception {
    final SSLContext provisioner =
        EnclaveTlsContexts.provisioner(FILES.keyStore(), FILES.keyStorePasswordFile());
    assertThat(handshake(TestChannelPki.create().enclaveContext(), provisioner)).isPresent();
    assertThat(clientSeen.get(5, TimeUnit.SECONDS)).contains(PKI.client().certificate());
  }

  @Test
  void aKeystoreWithOnlyASecretKeyIsRefused() throws Exception {
    final char[] password = TestChannelPki.PASSWORD.toCharArray();
    final KeyStore keyStore = KeyStore.getInstance("PKCS12");
    keyStore.load(null, password);
    keyStore.setEntry(
        "secret",
        new KeyStore.SecretKeyEntry(new SecretKeySpec(new byte[32], "AES")),
        new KeyStore.PasswordProtection(password));
    final Path file = dir.resolve("secret.p12");
    try (OutputStream out = Files.newOutputStream(file)) {
      keyStore.store(out, password);
    }

    assertThatThrownBy(() -> EnclaveTlsContexts.provisioner(file, FILES.keyStorePasswordFile()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(
            "TLS keystore "
                + file
                + " holds no private key with an X.509 certificate chain that its password"
                + " opens");
  }

  @Test
  void aWrongKeystorePasswordNamesTheKeystore() throws IOException {
    final Path wrongPassword = Files.writeString(dir.resolve("wrong.password"), "wrong\n");
    assertThatThrownBy(
            () ->
                EnclaveTlsContexts.webSigner(
                    FILES.keyStore(), wrongPassword, new PinnedEnclaveKey()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Cannot load TLS keystore " + FILES.keyStore() + ": ");
  }

  @Test
  void aMissingKeystoreNamesTheKeystore() {
    final Path missing = dir.resolve("missing.p12");
    assertThatThrownBy(() -> EnclaveTlsContexts.provisioner(missing, FILES.keyStorePasswordFile()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Cannot load TLS keystore " + missing + ": ");
  }
}
