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

import static java.nio.charset.StandardCharsets.US_ASCII;

import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.security.auth.x500.X500Principal;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * A test PKI for the TLS link to the enclave signer: a CA, a client certificate it issued with
 * extended key usage clientAuth, and a self-signed certificate that stands in for the enclave
 * channel key. Keys are EC P-256.
 */
public final class TestChannelPki {
  public static final String PASSWORD = "test-password";

  private static final String CA_NAME = "CN=web3signer test CA";
  private static final String CLIENT_NAME = "web3signer test client";
  private static final String ENCLAVE_NAME = "web3signer enclave signer";
  private static final String ALIAS = "identity";
  private static final Duration LEAF_BEFORE = Duration.ofHours(1);
  private static final Duration LEAF_VALIDITY = Duration.ofDays(30);
  private static final Duration CA_VALIDITY = Duration.ofDays(3650);
  private static final SecureRandom RANDOM = new SecureRandom();

  /**
   * A private key and the chain its holder presents: its certificate first, then the certificate of
   * the CA that issued it, unless it is self-signed.
   */
  public record Identity(PrivateKey privateKey, List<X509Certificate> chain) {
    public Identity {
      chain = List.copyOf(chain);
    }

    public X509Certificate certificate() {
      return chain.get(0);
    }
  }

  /** The files that Web3Signer's TLS options point at. */
  public record ClientFiles(
      Path keyStore, Path keyStorePasswordFile, Path enclavePublicKeyFile, Path caCertificate) {}

  private final Identity ca;
  private final Identity client;
  private final Identity enclave;
  private ClientFiles clientFiles;

  private TestChannelPki() {
    final Instant now = Instant.now();
    this.ca = newCa(now);
    this.client =
        issue(CLIENT_NAME, Tls.CLIENT_AUTH, now.minus(LEAF_BEFORE), now.plus(LEAF_VALIDITY));
    this.enclave = selfSigned(ENCLAVE_NAME);
  }

  private static Identity newCa(final Instant now) {
    final KeyPair keys = generateKeyPair();
    final X500Principal name = new X500Principal(CA_NAME);
    final X509Certificate certificate =
        build(
            name,
            keys.getPrivate(),
            name,
            keys.getPublic(),
            now.minus(LEAF_BEFORE),
            now.plus(CA_VALIDITY),
            builder -> {
              builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
              builder.addExtension(
                  Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
            });
    return new Identity(keys.getPrivate(), List.of(certificate));
  }

  private static final class Shared {
    private static final TestChannelPki INSTANCE = new TestChannelPki();
  }

  /** The PKI shared by every test of this JVM. */
  public static TestChannelPki shared() {
    return Shared.INSTANCE;
  }

  /** A new PKI, unrelated to {@link #shared()}. */
  public static TestChannelPki create() {
    return new TestChannelPki();
  }

  public X509Certificate ca() {
    return ca.certificate();
  }

  /** The client certificate, issued by {@link #ca()} with extended key usage clientAuth. */
  public Identity client() {
    return client;
  }

  /** A self-signed certificate that stands in for the enclave channel key. */
  public Identity enclave() {
    return enclave;
  }

  /**
   * A certificate issued by {@link #ca()} with key usage digitalSignature.
   *
   * @param extendedKeyUsageOidOrNull the one extended key usage, or null for no such extension
   */
  public Identity issue(
      final String commonName,
      final String extendedKeyUsageOidOrNull,
      final Instant notBefore,
      final Instant notAfter) {
    final KeyPair keys = generateKeyPair();
    final X509Certificate certificate =
        build(
            ca.certificate().getSubjectX500Principal(),
            ca.privateKey(),
            new X500Principal("CN=" + commonName),
            keys.getPublic(),
            notBefore,
            notAfter,
            builder -> {
              builder.addExtension(
                  Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
              if (extendedKeyUsageOidOrNull != null) {
                builder.addExtension(
                    Extension.extendedKeyUsage,
                    false,
                    new ExtendedKeyUsage(
                        KeyPurposeId.getInstance(
                            new ASN1ObjectIdentifier(extendedKeyUsageOidOrNull))));
              }
            });
    return new Identity(keys.getPrivate(), List.of(certificate, ca.certificate()));
  }

  /** A self-signed certificate without extensions. */
  public Identity selfSigned(final String commonName) {
    final KeyPair keys = generateKeyPair();
    final X500Principal name = new X500Principal("CN=" + commonName);
    final Instant now = Instant.now();
    return new Identity(
        keys.getPrivate(),
        List.of(
            build(
                name,
                keys.getPrivate(),
                name,
                keys.getPublic(),
                now.minus(LEAF_BEFORE),
                now.plus(LEAF_VALIDITY),
                builder -> {})));
  }

  /** As the real enclave: presents {@link #enclave()} and accepts any client chain. */
  public SSLContext enclaveContext() {
    return Tls.context(keyManagers(enclave), new AcceptingTrustManager(null), null);
  }

  /** Presents {@link #client()} and accepts {@link #enclave()}'s public key only. */
  public SSLContext clientContext() {
    return Tls.context(
        keyManagers(client), new AcceptingTrustManager(enclave.certificate().getPublicKey()), null);
  }

  /** Presents {@code identity} and accepts any enclave key. */
  public SSLContext clientContext(final Identity identity) {
    return Tls.context(keyManagers(identity), new AcceptingTrustManager(null), null);
  }

  /** Presents {@code identity} and accepts {@code enclaveKey} only. */
  public SSLContext clientContext(final Identity identity, final PublicKey enclaveKey) {
    return Tls.context(keyManagers(identity), new AcceptingTrustManager(enclaveKey), null);
  }

  /** Presents no certificate and accepts any enclave key. */
  public SSLContext anonymousContext() {
    return Tls.context(null, new AcceptingTrustManager(null), null);
  }

  /**
   * The files of {@link #client()}, written once to a temporary directory that is deleted when the
   * JVM exits: {@code client.p12} (alias {@code identity}, chain client and CA), {@code
   * client.p12.password}, {@code enclave-public-key.pem} and {@code channel-ca.pem}.
   */
  public synchronized ClientFiles clientFiles() {
    if (clientFiles == null) {
      try {
        final Path directory = Files.createTempDirectory("channel-pki");
        directory.toFile().deleteOnExit();
        final Path keyStore = writeKeyStore(client, directory.resolve("client.p12"));
        final Path publicKey = directory.resolve("enclave-public-key.pem");
        Files.writeString(
            publicKey,
            pem("PUBLIC KEY", enclave.certificate().getPublicKey().getEncoded()),
            US_ASCII);
        publicKey.toFile().deleteOnExit();
        final Path caCertificate = writeCertificatePem(ca(), directory.resolve("channel-ca.pem"));
        caCertificate.toFile().deleteOnExit();
        clientFiles = new ClientFiles(keyStore, passwordFile(keyStore), publicKey, caCertificate);
      } catch (final IOException e) {
        throw new UncheckedIOException(e);
      }
    }
    return clientFiles;
  }

  /**
   * Writes {@code identity} with its chain to a PKCS#12 keystore under alias {@code identity},
   * protected by {@link #PASSWORD}, and the password to {@code <file>.password}.
   */
  public Path writeKeyStore(final Identity identity, final Path file) throws IOException {
    try {
      final KeyStore keyStore = keyStore(identity);
      try (OutputStream out = Files.newOutputStream(file)) {
        keyStore.store(out, PASSWORD.toCharArray());
      }
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
    final Path password = passwordFile(file);
    Files.writeString(password, PASSWORD + "\n", US_ASCII);
    file.toFile().deleteOnExit();
    password.toFile().deleteOnExit();
    return file;
  }

  /** Writes {@code certificate} as PEM. */
  public static Path writeCertificatePem(final X509Certificate certificate, final Path file)
      throws IOException {
    try {
      Files.writeString(file, pem("CERTIFICATE", certificate.getEncoded()), US_ASCII);
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
    return file;
  }

  private static Path passwordFile(final Path keyStore) {
    return keyStore.resolveSibling(keyStore.getFileName() + ".password");
  }

  /** Key managers that present {@code identity}. */
  public static KeyManager[] keyManagers(final Identity identity) {
    try {
      final KeyManagerFactory factory = KeyManagerFactory.getInstance("PKIX");
      factory.init(keyStore(identity), PASSWORD.toCharArray());
      return factory.getKeyManagers();
    } catch (final GeneralSecurityException | IOException e) {
      throw new IllegalStateException(e);
    }
  }

  private static KeyStore keyStore(final Identity identity)
      throws GeneralSecurityException, IOException {
    final KeyStore keyStore = KeyStore.getInstance("PKCS12");
    keyStore.load(null, null);
    keyStore.setKeyEntry(
        ALIAS,
        identity.privateKey(),
        PASSWORD.toCharArray(),
        identity.chain().toArray(new Certificate[0]));
    return keyStore;
  }

  private static String pem(final String type, final byte[] der) {
    final String body = Base64.getMimeEncoder(64, "\n".getBytes(US_ASCII)).encodeToString(der);
    return "-----BEGIN " + type + "-----\n" + body + "\n-----END " + type + "-----\n";
  }

  private static KeyPair generateKeyPair() {
    try {
      final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
      generator.initialize(new ECGenParameterSpec("secp256r1"), RANDOM);
      return generator.generateKeyPair();
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  private interface Extensions {
    void add(X509v3CertificateBuilder builder) throws IOException;
  }

  private static X509Certificate build(
      final X500Principal issuer,
      final PrivateKey issuerKey,
      final X500Principal subject,
      final PublicKey subjectKey,
      final Instant notBefore,
      final Instant notAfter,
      final Extensions extensions) {
    try {
      final X509v3CertificateBuilder builder =
          new JcaX509v3CertificateBuilder(
              issuer,
              new BigInteger(63, RANDOM).add(BigInteger.ONE),
              Date.from(notBefore),
              Date.from(notAfter),
              subject,
              subjectKey);
      extensions.add(builder);
      return new JcaX509CertificateConverter()
          .getCertificate(
              builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey)));
    } catch (final IOException | GeneralSecurityException | OperatorCreationException e) {
      throw new IllegalStateException("Cannot build a test certificate", e);
    }
  }

  /**
   * Accepts any client chain, as the enclave does, and a server chain whose key is {@code
   * pinnedServerKey}, or any server chain when that is null.
   */
  private static final class AcceptingTrustManager extends X509ExtendedTrustManager {
    private final byte[] pinnedServerKey;

    AcceptingTrustManager(final PublicKey pinnedServerKey) {
      this.pinnedServerKey = pinnedServerKey == null ? null : pinnedServerKey.getEncoded();
    }

    private void checkServer(final X509Certificate[] chain) throws CertificateException {
      if (chain == null || chain.length == 0) {
        throw new CertificateException("no server certificate");
      }
      if (pinnedServerKey != null
          && !Arrays.equals(pinnedServerKey, chain[0].getPublicKey().getEncoded())) {
        throw new CertificateException("not the test enclave key");
      }
    }

    @Override
    public void checkClientTrusted(final X509Certificate[] chain, final String authType) {}

    @Override
    public void checkClientTrusted(
        final X509Certificate[] chain, final String authType, final Socket socket) {}

    @Override
    public void checkClientTrusted(
        final X509Certificate[] chain, final String authType, final SSLEngine engine) {}

    @Override
    public void checkServerTrusted(final X509Certificate[] chain, final String authType)
        throws CertificateException {
      checkServer(chain);
    }

    @Override
    public void checkServerTrusted(
        final X509Certificate[] chain, final String authType, final Socket socket)
        throws CertificateException {
      checkServer(chain);
    }

    @Override
    public void checkServerTrusted(
        final X509Certificate[] chain, final String authType, final SSLEngine engine)
        throws CertificateException {
      checkServer(chain);
    }

    @Override
    public X509Certificate[] getAcceptedIssuers() {
      return new X509Certificate[0];
    }
  }
}
