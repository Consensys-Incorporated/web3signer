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
import static java.time.temporal.ChronoUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import tech.pegasys.web3signer.enclave.transport.Connection;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.enclave.transport.Listener;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki.ClientFiles;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki.Identity;
import tech.pegasys.web3signer.enclave.transport.Tls;
import tech.pegasys.web3signer.enclave.transport.TlsConnection;
import tech.pegasys.web3signer.signing.TestEnclaveSignerParameters;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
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
  // the key of PKI.enclave()
  private static final Path PIN = TestEnclaveSignerParameters.enclavePublicKeyFile();
  private static final Instant HOUR_AGO = Instant.now().minus(Duration.ofHours(1));
  private static final Instant IN_A_DAY = Instant.now().plus(Duration.ofDays(1));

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

  private SSLContext webSigner(final Path publicKeyFile) {
    return EnclaveTlsContexts.webSigner(
        FILES.keyStore(), FILES.keyStorePasswordFile(), publicKeyFile);
  }

  @Test
  void webSignerAcceptsThePinnedKeyAndPresentsTheClientCertificate() throws Exception {
    assertThat(handshake(PKI.enclaveContext(), webSigner(PIN)))
        .contains(PKI.enclave().certificate());
    assertThat(clientSeen.get(5, TimeUnit.SECONDS)).contains(PKI.client().certificate());
  }

  @Test
  void webSignerRefusesAnotherKey() throws IOException {
    final Path file = PIN;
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
  void aKeystoreWithTwoClientIdentitiesIsRefused() throws Exception {
    final char[] password = TestChannelPki.PASSWORD.toCharArray();
    final KeyStore keyStore = KeyStore.getInstance("PKCS12");
    keyStore.load(null, password);
    final Identity other = PKI.issue("other", Tls.CLIENT_AUTH, HOUR_AGO, IN_A_DAY);
    for (final Map.Entry<String, Identity> identity :
        Map.of("client", PKI.client(), "other", other).entrySet()) {
      keyStore.setKeyEntry(
          identity.getKey(),
          identity.getValue().privateKey(),
          password,
          identity.getValue().chain().toArray(new X509Certificate[0]));
    }
    final Path file = dir.resolve("two.p12");
    try (OutputStream out = Files.newOutputStream(file)) {
      keyStore.store(out, password);
    }

    assertThatThrownBy(() -> EnclaveTlsContexts.provisioner(file, FILES.keyStorePasswordFile()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith(
            "TLS keystore " + file + " holds 2 private keys with an X.509 certificate chain (")
        .hasMessageContaining("client")
        .hasMessageContaining("other")
        .hasMessageEndingWith(
            "): keep only the client certificate's, since the enclave does not say which to"
                + " present");
  }

  @Test
  void anExpiredClientCertificateIsRefusedWithItsDates() throws IOException {
    final Instant notBefore = Instant.now().minus(Duration.ofDays(2)).truncatedTo(SECONDS);
    final Instant notAfter = notBefore.plus(Duration.ofDays(1));
    final Path file =
        PKI.writeKeyStore(
            PKI.issue("expired", Tls.CLIENT_AUTH, notBefore, notAfter), dir.resolve("expired.p12"));

    assertThatThrownBy(() -> EnclaveTlsContexts.webSigner(file, passwordFile(file), PIN))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(
            "TLS keystore "
                + file
                + ": the client certificate is not valid now (valid "
                + notBefore
                + " to "
                + notAfter
                + ")");
  }

  /** A CA certificate may be its own trust certificate, as {@code openssl req -x509} makes it. */
  @Test
  void aCaCertificateIsAccepted() throws IOException {
    final Path file = PKI.writeKeyStore(PKI.caIdentity(), dir.resolve("ca.p12"));

    assertThat(EnclaveTlsContexts.provisionerWithChain(file, passwordFile(file)).clientChain())
        .containsExactly(PKI.ca());
  }

  @Test
  void aSelfSignedCertificateWithoutExtensionsIsAccepted() throws IOException {
    final Identity leaf = PKI.selfSigned("leaf");
    final Path file = PKI.writeKeyStore(leaf, dir.resolve("leaf.p12"));

    assertThat(EnclaveTlsContexts.provisionerWithChain(file, passwordFile(file)).clientChain())
        .containsExactly(leaf.certificate());
  }

  @Test
  void theProvisionersChainIsTheOneItsContextPresents() throws Exception {
    final EnclaveTlsContexts.Provisioner provisioner =
        EnclaveTlsContexts.provisionerWithChain(FILES.keyStore(), FILES.keyStorePasswordFile());
    // the client certificate, then the CA that issued it
    assertThat(provisioner.clientChain()).containsExactly(PKI.client().certificate(), PKI.ca());
    handshake(PKI.enclaveContext(), provisioner.context());
    assertThat(clientSeen.get(5, TimeUnit.SECONDS)).contains(provisioner.clientChain()[0]);
  }

  private static Path passwordFile(final Path keyStore) {
    return keyStore.resolveSibling(keyStore.getFileName() + ".password");
  }

  @Test
  void aWrongKeystorePasswordNamesTheKeystore() throws IOException {
    final Path wrongPassword = Files.writeString(dir.resolve("wrong.password"), "wrong\n");
    assertThatThrownBy(() -> EnclaveTlsContexts.webSigner(FILES.keyStore(), wrongPassword, PIN))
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
    assertThat(EnclavePublicKeyFile.read(PIN)).isEqualTo(spki);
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
