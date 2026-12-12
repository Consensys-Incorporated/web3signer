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
package tech.pegasys.web3signer.enclave.signer.channel;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import tech.pegasys.web3signer.enclave.protocol.Messages.SealedTrust;
import tech.pegasys.web3signer.enclave.signer.TestEnvelopes;
import tech.pegasys.web3signer.enclave.signer.channel.TrustCertificate.TrustRejectedException;
import tech.pegasys.web3signer.enclave.transport.Tls;

import java.io.IOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Date;
import java.util.concurrent.atomic.AtomicReference;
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
import org.junit.jupiter.api.Test;

class TrustCertificateTest {
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final Instant NOW = Instant.now();
  private static final Instant HOUR_AGO = NOW.minus(Duration.ofHours(1));
  private static final Instant IN_A_DAY = NOW.plus(Duration.ofDays(1));
  private static final int CA_KEY_USAGE = KeyUsage.keyCertSign | KeyUsage.cRLSign;

  private final byte[] dek = TestEnvelopes.randomBytes(32);
  private final TrustCertificate trust = new TrustCertificate();

  private record Issuer(PrivateKey key, X509Certificate certificate) {}

  private static KeyPair keyPair() {
    try {
      final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
      generator.initialize(new ECGenParameterSpec("secp256r1"), RANDOM);
      return generator.generateKeyPair();
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  /** A self-signed CA, with key usage {@code keyUsage} unless it is null. */
  private static Issuer ca(final Integer keyUsage, final Instant notAfter) {
    return ca(keyUsage == null ? null : keyUsage(keyUsage), HOUR_AGO, notAfter);
  }

  /** A self-signed CA, with the key usage extension {@code keyUsage} unless it is null. */
  private static Issuer ca(
      final Extension keyUsage, final Instant notBefore, final Instant notAfter) {
    final KeyPair keys = keyPair();
    final X500Principal name = new X500Principal("CN=test ca");
    return new Issuer(
        keys.getPrivate(),
        build(name, keys.getPrivate(), name, keys, true, keyUsage, null, notBefore, notAfter));
  }

  /** A client certificate issued by {@code issuer}, with extended key usage clientAuth. */
  private static X509Certificate client(final Issuer issuer, final boolean ca) {
    return client(
        issuer,
        ca,
        keyUsage(KeyUsage.digitalSignature | (ca ? KeyUsage.keyCertSign : 0)),
        HOUR_AGO,
        IN_A_DAY);
  }

  private static X509Certificate client(
      final Issuer issuer,
      final boolean ca,
      final Extension keyUsage,
      final Instant notBefore,
      final Instant notAfter) {
    return build(
        issuer.certificate().getSubjectX500Principal(),
        issuer.key(),
        new X500Principal("CN=test client"),
        keyPair(),
        ca,
        keyUsage,
        Tls.CLIENT_AUTH,
        notBefore,
        notAfter);
  }

  /** A critical key usage extension of {@code bits}. */
  private static Extension keyUsage(final int bits) {
    try {
      return new Extension(Extension.keyUsage, true, new KeyUsage(bits).getEncoded());
    } catch (final IOException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * A non-critical key usage extension whose value is an INTEGER instead of a BIT STRING: the JDK
   * parses the certificate and returns null from {@code getKeyUsage}, as for no extension.
   */
  private static Extension unreadableKeyUsage() {
    return new Extension(Extension.keyUsage, false, new byte[] {0x02, 0x01, 0x05});
  }

  private static X509Certificate build(
      final X500Principal issuer,
      final PrivateKey issuerKey,
      final X500Principal subject,
      final KeyPair subjectKeys,
      final boolean ca,
      final Extension keyUsage,
      final String extendedKeyUsage,
      final Instant notBefore,
      final Instant notAfter) {
    try {
      final X509v3CertificateBuilder builder =
          new JcaX509v3CertificateBuilder(
              issuer,
              new BigInteger(63, RANDOM).add(BigInteger.ONE),
              Date.from(notBefore),
              Date.from(notAfter),
              subject,
              subjectKeys.getPublic());
      if (ca) {
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
      }
      if (keyUsage != null) {
        builder.addExtension(keyUsage);
      }
      if (extendedKeyUsage != null) {
        builder.addExtension(
            Extension.extendedKeyUsage,
            false,
            new ExtendedKeyUsage(
                KeyPurposeId.getInstance(new ASN1ObjectIdentifier(extendedKeyUsage))));
      }
      return new JcaX509CertificateConverter()
          .getCertificate(
              builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey)));
    } catch (final IOException | GeneralSecurityException | OperatorCreationException e) {
      throw new IllegalStateException(e);
    }
  }

  private void assertRejected(
      final SealedTrust sealed, final X509Certificate client, final String message) {
    assertThatThrownBy(() -> trust.load(sealed, dek, client))
        .isInstanceOf(TrustRejectedException.class)
        .hasMessage(message);
  }

  @Test
  void aTagOverTheBareCertificateIsRefused() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    final X509Certificate client = client(ca, false);
    final byte[] der = ca.certificate().getEncoded();
    assertRejected(
        TestEnvelopes.sealTrust(dek, der, der),
        client,
        "the trust certificate is not sealed under this data key");
    assertThat(trust.isInstalled()).isFalse();

    assertThat(trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, client)).isTrue();
    assertThat(trust.isInstalled()).isTrue();
  }

  @Test
  void bytesAfterTheCertificateAreRefused() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    final byte[] der =
        Arrays.copyOf(ca.certificate().getEncoded(), 1 + ca.certificate().getEncoded().length);
    assertRejected(
        TestEnvelopes.sealTrust(dek, der, SealedTrust.additionalData(der)),
        client(ca, false),
        "the trust certificate is not exactly one DER certificate");
    assertThat(trust.isInstalled()).isFalse();
  }

  @Test
  void aCaWhoseKeyUsageDoesNotAllowCertificateSigningIsRefused() throws Exception {
    final Issuer ca = ca(KeyUsage.digitalSignature | KeyUsage.cRLSign, IN_A_DAY);
    assertRejected(
        TestEnvelopes.sealTrust(dek, ca.certificate()),
        client(ca, false),
        "the trust certificate is a CA whose key usage does not allow certificate signing");
    assertThat(trust.isInstalled()).isFalse();

    // without key usage, a CA may sign certificates
    final Issuer noKeyUsage = ca(null, IN_A_DAY);
    assertThat(
            new TrustCertificate()
                .load(
                    TestEnvelopes.sealTrust(dek, noKeyUsage.certificate()),
                    dek,
                    client(noKeyUsage, false)))
        .isTrue();
  }

  @Test
  void aCaTrustCertificateRefusesAClientCertificateThatIsACa() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    final X509Certificate client = client(ca, false);
    trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, client);
    assertThat(trust.rejection(client)).isNull();
    assertThat(trust.rejection(client(ca, true)))
        .isEqualTo("client certificate is a CA certificate");
  }

  @Test
  void aTrustCertificateThatDoesNotAcceptTheLoadingClientIsNotInstalled() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    final X509Certificate otherClient = client(ca(CA_KEY_USAGE, IN_A_DAY), false);
    assertRejected(
        TestEnvelopes.sealTrust(dek, ca.certificate()),
        otherClient,
        "the trust certificate does not accept the client certificate of this connection: client"
            + " certificate is not issued by the trust certificate");
    assertThat(trust.isInstalled()).isFalse();
    // every client is accepted while nothing is installed
    assertThat(trust.rejection(otherClient)).isNull();
  }

  @Test
  void theSameCertificateLoadsAgainAndAnotherOneIsRefused() throws Exception {
    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    final X509Certificate client = client(ca, false);
    assertThat(trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, client)).isTrue();
    assertThat(trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, client)).isFalse();
    assertRejected(
        TestEnvelopes.sealTrust(dek, client), client, "another trust certificate is installed");
  }

  @Test
  void theTrustCertificateMustBeValidAtEveryCheck() throws Exception {
    // the certificates and the clock start from the same instant, whatever the wall clock does
    final Issuer ca = ca(CA_KEY_USAGE, NOW.plusSeconds(60));
    final X509Certificate client = client(ca, false);
    final AtomicReference<Instant> now = new AtomicReference<>(NOW);
    final TrustCertificate clocked = new TrustCertificate(clockOf(now));
    clocked.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, client);
    assertThat(clocked.rejection(client)).isNull();
    now.set(ca.certificate().getNotAfter().toInstant().plusSeconds(1));
    assertThat(clocked.rejection(client)).isEqualTo("the trust certificate has expired");
  }

  @Test
  void aKeyUsageThatDoesNotParseIsRefused() throws Exception {
    final Issuer unreadable = ca(unreadableKeyUsage(), HOUR_AGO, IN_A_DAY);
    assertThat(unreadable.certificate().getKeyUsage()).isNull();
    assertRejected(
        TestEnvelopes.sealTrust(dek, unreadable.certificate()),
        client(unreadable, false),
        "the trust certificate has a key usage that cannot be read");
    assertThat(trust.isInstalled()).isFalse();

    final Issuer ca = ca(CA_KEY_USAGE, IN_A_DAY);
    final X509Certificate unreadableClient =
        client(ca, false, unreadableKeyUsage(), HOUR_AGO, IN_A_DAY);
    assertThat(unreadableClient.getKeyUsage()).isNull();
    // as a leaf trust certificate
    assertRejected(
        TestEnvelopes.sealTrust(dek, unreadableClient),
        unreadableClient,
        "the trust certificate has a key usage that cannot be read");
    assertThat(trust.isInstalled()).isFalse();

    // as a client certificate of a CA trust certificate
    final X509Certificate client = client(ca, false);
    trust.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, client);
    assertThat(trust.rejection(unreadableClient))
        .isEqualTo("client certificate has a key usage that cannot be read");
  }

  /**
   * The trust certificate and the client certificate are checked at one instant. The clock jumps a
   * day at every read: a client certificate not valid yet at the instant the trust certificate is
   * checked must not pass because a later read finds it valid.
   */
  @Test
  void bothCertificatesAreCheckedAtTheSameInstant() throws Exception {
    final Issuer ca = ca(keyUsage(CA_KEY_USAGE), HOUR_AGO, NOW.plus(Duration.ofHours(2)));
    final X509Certificate client =
        client(
            ca,
            false,
            keyUsage(KeyUsage.digitalSignature),
            NOW.plus(Duration.ofHours(1)),
            NOW.plus(Duration.ofDays(5)));
    final AtomicReference<Instant> now = new AtomicReference<>(NOW);
    final AtomicReference<Duration> step = new AtomicReference<>(Duration.ofDays(1));
    final TrustCertificate clocked = new TrustCertificate(clockOf(now, step));

    // at NOW the client certificate is not valid yet; a day later the trust certificate has expired
    assertThatThrownBy(
            () -> clocked.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, client))
        .isInstanceOf(TrustRejectedException.class)
        .hasMessage(
            "the trust certificate does not accept the client certificate of this connection:"
                + " client certificate is not valid yet");

    // installed while both are valid
    now.set(NOW.plus(Duration.ofMinutes(90)));
    step.set(Duration.ZERO);
    assertThat(clocked.load(TestEnvelopes.sealTrust(dek, ca.certificate()), dek, client)).isTrue();

    now.set(NOW);
    step.set(Duration.ofDays(1));
    assertThat(clocked.rejection(client)).isEqualTo("client certificate is not valid yet");
  }

  /** A clock that reads {@code now}. */
  private static Clock clockOf(final AtomicReference<Instant> now) {
    return clockOf(now, new AtomicReference<>(Duration.ZERO));
  }

  /** A clock that reads {@code now}, then advances it by {@code step}. */
  private static Clock clockOf(
      final AtomicReference<Instant> now, final AtomicReference<Duration> step) {
    return new Clock() {
      @Override
      public ZoneId getZone() {
        return ZoneOffset.UTC;
      }

      @Override
      public Clock withZone(final ZoneId zone) {
        return this;
      }

      @Override
      public Instant instant() {
        return now.getAndUpdate(instant -> instant.plus(step.get()));
      }
    };
  }
}
