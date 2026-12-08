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

import static java.nio.charset.StandardCharsets.US_ASCII;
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
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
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
    CompletableFuture.runAsync(
        () -> {
          try {
            TlsConnection.handshake(accepting.accept(), Tls.serverEngine(server));
          } catch (final IOException e) {
            // the client refused the key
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

  private SSLContext webSigner(final Path publicKeyFile) {
    return EnclaveTlsContexts.webSigner(
        FILES.keyStore(), FILES.keyStorePasswordFile(), publicKeyFile);
  }

  @Test
  void webSignerAcceptsThePinnedKey() throws IOException {
    assertThat(handshake(PKI.enclaveContext(), webSigner(FILES.enclavePublicKeyFile())))
        .contains(PKI.enclave().certificate());
  }

  @Test
  void webSignerRefusesAnotherKey() throws IOException {
    final Path file = FILES.enclavePublicKeyFile();
    final SSLContext otherEnclave = TestChannelPki.create().enclaveContext();
    assertThatThrownBy(() -> handshake(otherEnclave, webSigner(file)))
        .isInstanceOf(SSLHandshakeException.class)
        .hasMessageContaining(
            "the enclave signer's TLS key differs from "
                + file
                + ": the enclave restarted and was not provisioned again, or something else"
                + " answered");
  }

  @Test
  void webSignerWithoutThePublicKeyFileSaysToProvisionFirst() {
    final Path missing = dir.resolve("enclave-public-key.pem");
    final String expected =
        "no enclave signer public key in " + missing + ": provision the enclave first";
    assertThatThrownBy(() -> handshake(PKI.enclaveContext(), webSigner(missing)))
        .isInstanceOf(SSLHandshakeException.class)
        .hasMessageContaining(expected)
        // the loader and the health check log the root cause's message
        .rootCause()
        .hasMessage(expected);
  }

  @Test
  void webSignerReadsTheFileAgainForEveryHandshake() throws IOException {
    final Path file = dir.resolve("enclave-public-key.pem");
    final SSLContext client = webSigner(file);
    EnclavePublicKeyFile.write(file, PKI.enclave().certificate().getPublicKey().getEncoded());
    assertThat(handshake(PKI.enclaveContext(), client)).isPresent();

    // the enclave restarted with a new key, and was provisioned again
    final TestChannelPki restarted = TestChannelPki.create();
    assertThatThrownBy(() -> handshake(restarted.enclaveContext(), client))
        .isInstanceOf(SSLHandshakeException.class);
    EnclavePublicKeyFile.write(file, restarted.enclave().certificate().getPublicKey().getEncoded());
    assertThat(handshake(restarted.enclaveContext(), client))
        .contains(restarted.enclave().certificate());
    assertThatThrownBy(() -> handshake(PKI.enclaveContext(), client))
        .isInstanceOf(SSLHandshakeException.class);
  }

  @Test
  void provisionerPresentsItsCertificateAndAcceptsAnyEnclaveKey() throws IOException {
    final SSLContext provisioner =
        EnclaveTlsContexts.provisioner(FILES.keyStore(), FILES.keyStorePasswordFile());
    assertThat(handshake(TestChannelPki.create().enclaveContext(), provisioner)).isPresent();
  }

  @Test
  void anonymousAcceptsAnyEnclaveKey() throws IOException {
    assertThat(handshake(PKI.enclaveContext(), EnclaveTlsContexts.anonymous())).isPresent();
  }

  @Test
  void aWrongKeystorePasswordNamesTheKeystore() throws IOException {
    final Path wrongPassword = Files.writeString(dir.resolve("wrong.password"), "wrong\n");
    assertThatThrownBy(
            () ->
                EnclaveTlsContexts.webSigner(
                    FILES.keyStore(), wrongPassword, FILES.enclavePublicKeyFile()))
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

  @Test
  void theEnclavePublicKeyFileRoundTrips() throws IOException {
    final Path file = dir.resolve("key.pem");
    final byte[] spki = PKI.enclave().certificate().getPublicKey().getEncoded();
    EnclavePublicKeyFile.write(file, spki);
    assertThat(EnclavePublicKeyFile.read(file)).isEqualTo(spki);
    assertThat(Files.readString(file, US_ASCII))
        .startsWith("-----BEGIN PUBLIC KEY-----\n")
        .endsWith("-----END PUBLIC KEY-----\n");
    assertThat(EnclavePublicKeyFile.read(FILES.enclavePublicKeyFile())).isEqualTo(spki);
    // replaced, leaving no temporary file behind
    EnclavePublicKeyFile.write(file, spki);
    try (var files = Files.list(dir)) {
      assertThat(files).containsExactly(file);
    }
  }

  @Test
  void anEnclavePublicKeyFileThatIsNotAPemEcKeyIsRefused() throws IOException {
    final Path garbage = Files.writeString(dir.resolve("garbage.pem"), "not a key\n");
    assertThatThrownBy(() -> EnclavePublicKeyFile.read(garbage))
        .isInstanceOf(IOException.class)
        .hasMessage("Not a PEM EC public key: " + garbage);
    assertThatThrownBy(() -> EnclavePublicKeyFile.read(dir.resolve("missing.pem")))
        .isInstanceOf(NoSuchFileException.class);
  }
}
